package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.AuthTokenPair;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Port for token issuance and validation.
 * Default implementation: JwtTokenService in auth-token module.
 */
public interface TokenService {

    String generateAccessToken(String userId, String email,
                               String role, List<String> permissions,
                               Map<String, Object> extraClaims);

    /**
     * @param tokenVersion this token's version within its session's rotation chain (see
     *                     RefreshTokenReuseDetector) — starts at 0 for a session's first
     *                     refresh token, incremented by 1 on every successful rotation.
     */
    String generateRefreshToken(String userId, String sessionId, Instant expiresAt, long tokenVersion);

    /** Returns claims map if valid, throws if expired or tampered. */
    Map<String, Object> validateAccessToken(String token);

    Map<String, Object> validateRefreshToken(String token);

    /** Extract expiry from an already-expired token (for logging). Does not throw. */
    Instant extractRefreshExpiry(String token);

    long getAccessExpiryMs();

    long getRefreshExpiryMs();
}
