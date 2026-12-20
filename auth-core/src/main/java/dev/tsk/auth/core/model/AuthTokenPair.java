package dev.tsk.auth.core.model;

import java.util.List;

/**
 * Issued to the client after successful authentication.
 * The accessToken is short-lived.
 * The refreshToken field contains the AES-GCM encrypted cookie value (not the raw JWT) —
 * it is ready to be placed directly into the Set-Cookie header without further encryption.
 *
 * @param refreshExpiresInMs how long the refresh cookie set alongside this pair is valid for
 *                            (the "Remember me" TTL when true, a short session TTL otherwise —
 *                            see AuthOrchestrator#issueTokens) — the Set-Cookie Max-Age the caller
 *                            issuing this pair must use, not a fixed config value.
 */
public record AuthTokenPair(
        String accessToken,
        String refreshToken,
        long   expiresInMs,
        long   refreshExpiresInMs,
        String userId,
        String email,
        String username,
        String role,
        List<String> permissions,
        String sessionId
) {}
