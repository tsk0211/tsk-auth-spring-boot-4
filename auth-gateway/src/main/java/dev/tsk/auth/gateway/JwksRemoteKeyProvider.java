package dev.tsk.auth.gateway;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.port.KeyProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.crypto.SecretKey;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * KeyProvider that fetches RSA public keys from a remote JWKS endpoint.
 *
 * Used by the gateway so it can verify JWTs issued by the auth service
 * without needing access to the private signing keys.
 *
 * Keys are cached for jwksCacheSeconds and refreshed lazily on the next
 * request after the cache expires. A failed refresh keeps the stale cache
 * (fail-open) so transient auth-service outages do not lock out all users.
 *
 * Only validateAccessToken() is supported: privateKeyFor and aesKeyFor
 * throw UnsupportedOperationException — gateways do not sign tokens.
 */
public class JwksRemoteKeyProvider implements KeyProvider {

    private static final Logger log = LoggerFactory.getLogger(JwksRemoteKeyProvider.class);

    private final String jwksUrl;
    private final Duration cacheTtl;
    private final ObjectMapper mapper;
    private final HttpClient httpClient;

    /**
     * Minimum time between two fetches. A key rotation is picked up by a forced refresh when an unknown kid shows
     * up, and an outage of the auth service must not make every request wait for a failing fetch; this bounds both,
     * and stops a caller who sends random kids from turning the gateway into a request amplifier.
     */
    static final Duration DEFAULT_MIN_FETCH_INTERVAL = Duration.ofSeconds(10);

    private final Duration minFetchInterval;

    private volatile Map<String, PublicKey> cachedKeys = Map.of();
    private volatile Instant cacheExpiresAt = Instant.EPOCH;
    private volatile Instant lastFetchAttempt = Instant.EPOCH;

    public JwksRemoteKeyProvider(String jwksUrl, long jwksCacheSeconds) {
        this(jwksUrl, jwksCacheSeconds,
                HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build(), true);
    }

    /**
     * @param httpClient  the client to fetch the JWKS with (a test passes a mock here)
     * @param eagerLoad   true (what the public constructor does) fetches the keys now, retrying with backoff while the
     *                    backend is starting up; false leaves the cache empty so the first request loads it. Tests use
     *                    false: eager loading against an unreachable URL sleeps for a full minute per instance.
     */
    JwksRemoteKeyProvider(String jwksUrl, long jwksCacheSeconds, HttpClient httpClient, boolean eagerLoad) {
        this(jwksUrl, jwksCacheSeconds, httpClient, eagerLoad, DEFAULT_MIN_FETCH_INTERVAL);
    }

    JwksRemoteKeyProvider(String jwksUrl, long jwksCacheSeconds, HttpClient httpClient, boolean eagerLoad,
                          Duration minFetchInterval) {
        this.minFetchInterval = minFetchInterval;
        this.jwksUrl = jwksUrl;
        this.cacheTtl = Duration.ofSeconds(jwksCacheSeconds);
        this.mapper = new ObjectMapper();
        this.httpClient = httpClient;
        if (eagerLoad) {
            // Eagerly populate the cache; retry with backoff while the backend is starting up
            refreshWithRetry();
        }
    }

    @Override
    public PublicKey publicKeyFor(String kid) {
        refreshIfExpired();
        PublicKey key = cachedKeys.get(kid);
        if (key == null) {
            // Kid not in cache — try a forced refresh (key may have just been rotated)
            refreshKeys(true);
            key = cachedKeys.get(kid);
        }
        if (key == null) {
            throw new IllegalArgumentException("Unknown kid: " + kid + " — not found in JWKS at " + jwksUrl);
        }
        return key;
    }

    @Override
    public Map<String, PublicKey> allPublicKeysFor(String keyType) {
        refreshIfExpired();
        return Map.copyOf(cachedKeys);
    }

    /**
     * Gateway only validates access tokens — all access-token kids map to "ACCESS".
     */
    @Override
    public String keyTypeFor(String kid) {
        return "ACCESS";
    }

    /**
     * Gateway does not need to know the active kid (it does not sign tokens).
     */
    @Override
    public String activeKidFor(String keyType) {
        return null;
    }

    @Override
    public java.security.PrivateKey privateKeyFor(String kid) {
        throw new UnsupportedOperationException("Gateway does not hold private keys");
    }

    @Override
    public SecretKey aesKeyFor(String kid) {
        throw new UnsupportedOperationException("Gateway does not hold AES keys");
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    private void refreshWithRetry() {
        int[] backoffSeconds = {2, 4, 8, 16, 30};
        for (int i = 0; i <= backoffSeconds.length; i++) {
            lastFetchAttempt = Instant.EPOCH;   // start-up retries follow their own backoff
            refreshKeys(false);
            if (!cachedKeys.isEmpty()) return;
            if (i < backoffSeconds.length) {
                int wait = backoffSeconds[i];
                log.info("[tsk-auth] Backend not ready yet, retrying JWKS in {}s ({}/{})…", wait, i + 1, backoffSeconds.length);
                try { Thread.sleep(wait * 1000L); } catch (InterruptedException e) { Thread.currentThread().interrupt(); return; }
            }
        }
        log.warn("[tsk-auth] JWKS cache still empty after retries — gateway will retry on first request");
    }

    private void refreshIfExpired() {
        if (Instant.now().isAfter(cacheExpiresAt)) {
            refreshKeys(false);
        }
    }

    private synchronized void refreshKeys(boolean force) {
        Instant now = Instant.now();
        // Double-checked: another thread may have refreshed while we were waiting (a forced refresh skips this)
        if (!force && now.isBefore(cacheExpiresAt)) {
            return;
        }
        if (now.isBefore(lastFetchAttempt.plus(minFetchInterval))) {
            return;
        }
        lastFetchAttempt = now;
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(jwksUrl))
                    .timeout(Duration.ofSeconds(5))
                    .GET()
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                log.warn("[tsk-auth] JWKS fetch returned HTTP {} — keeping stale cache", response.statusCode());
                return;
            }

            Map<String, PublicKey> keys = parseJwks(response.body());
            cachedKeys = Map.copyOf(keys);
            cacheExpiresAt = Instant.now().plus(cacheTtl);
            log.debug("[tsk-auth] JWKS refreshed — {} key(s) cached", keys.size());

        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.warn("[tsk-auth] JWKS refresh interrupted ({}), keeping stale cache", jwksUrl);
        } catch (Exception e) {
            // Fail-open: a transient error keeps stale cache rather than locking out users
            log.warn("[tsk-auth] JWKS refresh failed ({}), keeping stale cache: {}", jwksUrl, e.getMessage());
        }
    }

    private Map<String, PublicKey> parseJwks(String json) throws Exception {
        JsonNode root = mapper.readTree(json);
        JsonNode keysNode = root.get("keys");
        if (keysNode == null || !keysNode.isArray()) {
            throw new IllegalStateException("JWKS response missing 'keys' array");
        }

        Map<String, PublicKey> result = new HashMap<>();
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");

        for (JsonNode keyNode : keysNode) {
            String kty = keyNode.path("kty").asText();
            if (!"RSA".equals(kty)) {
                continue;
            }

            String kid = keyNode.path("kid").asText();
            String nB64 = keyNode.path("n").asText();
            String eB64 = keyNode.path("e").asText();

            if (kid.isBlank() || nB64.isBlank() || eB64.isBlank()) {
                log.warn("[tsk-auth] JWKS entry missing kid/n/e — skipping");
                continue;
            }

            Base64.Decoder decoder = Base64.getUrlDecoder();
            BigInteger modulus = new BigInteger(1, decoder.decode(nB64));
            BigInteger exponent = new BigInteger(1, decoder.decode(eB64));

            PublicKey publicKey = keyFactory.generatePublic(new RSAPublicKeySpec(modulus, exponent));
            result.put(kid, publicKey);
        }
        return result;
    }
}
