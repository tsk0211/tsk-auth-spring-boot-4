package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.GeoLocation;

import java.util.Optional;

/**
 * Port for IP geolocation lookups.
 *
 * Default implementation: HttpIpGeolocationService (ipapi.co) — registered when
 * tsk.auth.geolocation.enabled=true.
 *
 * Results are cached per-IP for 24 hours. Private/loopback IPs return Optional.empty().
 * Lookup failures log a warning and return Optional.empty() — never block auth flow.
 */
public interface IpGeolocationService {

    /**
     * Look up geolocation for an IP address.
     *
     * @param ip  client IP address (IPv4 or IPv6)
     * @return    Optional.empty() if private IP, unknown, or lookup failed
     */
    Optional<GeoLocation> lookup(String ip);
}
