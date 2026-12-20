package dev.tsk.auth.autoconfigure.geolocation;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.GeoLocation;
import dev.tsk.auth.core.port.IpGeolocationService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * IP geolocation via ipapi.co (free tier: 1000 requests/day, no API key).
 *
 * API endpoint: https://ipapi.co/{ip}/json/
 * Response: { "ip": "1.2.3.4", "city": "London", "country_code": "GB", ... }
 *
 * Caching:
 *   Results cached in-memory per IP for 24 hours (cacheTtl).
 *   Cache is rebuilt on pod restart — no external cache dependency.
 *   Private/loopback IPs are rejected before any HTTP call.
 *
 * Failure handling:
 *   - HTTP error or timeout → log warning, return Optional.empty()
 *   - Deserialization error → log warning, return Optional.empty()
 *   - Never blocks or throws from the auth flow.
 *
 * Production upgrades:
 *   - For higher volume, override with MaxMind GeoIP2 bean (no HTTP calls):
 *     @Bean IpGeolocationService geoService() { return new MaxMindGeoIpService(db); }
 *   - Or use ip-api.com, ipstack.com, etc. with the same Optional<GeoLocation> contract.
 */
public class HttpIpGeolocationService implements IpGeolocationService {

    private static final Logger log = LoggerFactory.getLogger(HttpIpGeolocationService.class);

    private static final String IPAPI_URL      = "https://ipapi.co/%s/json/";
    private static final Duration TIMEOUT       = Duration.ofSeconds(3);
    private static final int      MAX_CACHE_SIZE = 50_000;

    private final ObjectMapper        objectMapper;
    private final Duration            cacheTtl;
    private final HttpClient          httpClient;

    // IP → (GeoLocation, fetchedAt) — lazily expires on next read; bounded at MAX_CACHE_SIZE
    private final ConcurrentHashMap<String, CachedEntry> cache = new ConcurrentHashMap<>();
    // Per-IP lock objects — prevent concurrent HTTP calls for the same IP (thundering herd)
    private final ConcurrentHashMap<String, Object> ipLocks = new ConcurrentHashMap<>();

    public HttpIpGeolocationService(ObjectMapper objectMapper, Duration cacheTtl) {
        this(objectMapper, cacheTtl, HttpClient.newBuilder().connectTimeout(TIMEOUT).build());
    }

    /** For tests: lets a stub client stand in for the network. */
    HttpIpGeolocationService(ObjectMapper objectMapper, Duration cacheTtl, HttpClient httpClient) {
        this.objectMapper = objectMapper;
        this.cacheTtl     = cacheTtl;
        this.httpClient   = httpClient;
    }

    @Override
    public Optional<GeoLocation> lookup(String ip) {
        if (ip == null || isPrivateOrLoopback(ip)) return Optional.empty();

        // Cache hit — check before acquiring any lock
        CachedEntry cached = cache.get(ip);
        if (cached != null && !cached.isExpired(cacheTtl)) {
            return Optional.ofNullable(cached.geo);
        }

        // Acquire a per-IP lock to ensure only one HTTP call is in-flight per IP.
        // This prevents burst logins from the same source IP burning the daily quota.
        Object lock = ipLocks.computeIfAbsent(ip, k -> new Object());
        synchronized (lock) {
            // Double-check inside the lock — another thread may have populated the cache.
            CachedEntry recheck = cache.get(ip);
            if (recheck != null && !recheck.isExpired(cacheTtl)) {
                return Optional.ofNullable(recheck.geo);
            }

            // Evict oldest entries when the cache is at capacity before adding a new one.
            if (cache.size() >= MAX_CACHE_SIZE) {
                evictExpired();
                // If still at capacity after eviction, remove the oldest entry by fetchedAt.
                if (cache.size() >= MAX_CACHE_SIZE) {
                    cache.entrySet().stream()
                            .min(java.util.Comparator.comparing(e -> e.getValue().fetchedAt()))
                            .map(java.util.Map.Entry::getKey)
                            .ifPresent(oldest -> { cache.remove(oldest); ipLocks.remove(oldest); });
                }
            }

            try {
                HttpRequest request = HttpRequest.newBuilder()
                        .uri(URI.create(String.format(IPAPI_URL, ip)))
                        .timeout(TIMEOUT)
                        .header("User-Agent", "tsk-auth/1.0")
                        .GET()
                        .build();

                HttpResponse<String> response = httpClient.send(request,
                        HttpResponse.BodyHandlers.ofString());

                if (response.statusCode() == 429) {
                    log.warn("[tsk-auth/geo] ipapi.co rate limit reached. Consider MaxMind for high volume.");
                    return Optional.empty();
                }
                if (response.statusCode() != 200) {
                    log.warn("[tsk-auth/geo] ipapi.co returned HTTP {} for IP {}", response.statusCode(), ip);
                    return Optional.empty();
                }

                GeoLocation geo = parseResponse(response.body());
                cache.put(ip, new CachedEntry(geo, Instant.now()));
                return Optional.ofNullable(geo);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                log.warn("[tsk-auth/geo] Geolocation lookup interrupted for {}", ip);
                return Optional.empty();
            } catch (Exception e) {
                log.warn("[tsk-auth/geo] Geolocation lookup failed for {}: {}", ip, e.getMessage());
                return Optional.empty();
            }
        }
    }

    private void evictExpired() {
        cache.entrySet().removeIf(e -> e.getValue().isExpired(cacheTtl));
        ipLocks.keySet().removeIf(k -> !cache.containsKey(k));
    }

    @SuppressWarnings("unchecked")
    private GeoLocation parseResponse(String body) {
        try {
            Map<String, Object> map = objectMapper.readValue(body, Map.class);
            // ipapi.co returns { "error": true, "reason": "..." } for invalid IPs
            if (Boolean.TRUE.equals(map.get("error"))) return null;

            GeoLocation geo = new GeoLocation();
            geo.setIp(str(map, "ip"));
            geo.setCountryCode(str(map, "country_code"));
            geo.setCountryName(str(map, "country_name"));
            geo.setRegion(str(map, "region"));
            geo.setCity(str(map, "city"));
            geo.setTimezone(str(map, "timezone"));
            geo.setOrg(str(map, "org"));

            Object lat = map.get("latitude");
            Object lon = map.get("longitude");
            if (lat instanceof Number) geo.setLatitude(((Number) lat).doubleValue());
            if (lon instanceof Number) geo.setLongitude(((Number) lon).doubleValue());

            return geo;
        } catch (Exception e) {
            log.debug("[tsk-auth/geo] Failed to parse ipapi.co response: {}", e.getMessage());
            return null;
        }
    }

    private static String str(Map<String, Object> map, String key) {
        Object v = map.get(key);
        return v instanceof String s ? s : null;
    }

    /** RFC 1918 private ranges + loopback — no point looking these up. */
    private static boolean isPrivateOrLoopback(String ip) {
        return ip.startsWith("10.")
                || ip.startsWith("192.168.")
                || ip.startsWith("172.") && isPrivate172(ip)
                || ip.startsWith("127.")
                || ip.equals("::1")
                || ip.equals("0:0:0:0:0:0:0:1")
                || ip.startsWith("fc")
                || ip.startsWith("fd")
                || ip.equals("localhost");
    }

    private static boolean isPrivate172(String ip) {
        try {
            int second = Integer.parseInt(ip.split("\\.")[1]);
            return second >= 16 && second <= 31;
        } catch (Exception e) {
            return false;
        }
    }

    private record CachedEntry(GeoLocation geo, Instant fetchedAt) {
        boolean isExpired(Duration ttl) {
            return Instant.now().isAfter(fetchedAt.plus(ttl));
        }
    }
}
