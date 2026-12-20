package dev.tsk.auth.core.port;

/**
 * Port for tracking and enforcing login attempt limits.
 *
 * Used to prevent brute-force attacks on factor submission, POST /sessions/{loginId}/factors (credential flows)
 * and /oauth/token (client_credentials grant).
 *
 * The key is typically "ip:identifier" for interactive login, or "m2m:clientId"
 * for client credentials. Implementations decide the lockout policy.
 *
 * Default implementation: InMemoryAttemptTracker (10 attempts, 15-minute lockout).
 * Override by providing your own @Bean AttemptTracker for Redis-backed or DB-backed tracking.
 */
public interface AttemptTracker {

    /** @return true if this key is currently locked out */
    boolean isLocked(String key);

    /** Record a failed attempt. Implementations trigger lockout after threshold is reached. */
    void recordFailure(String key);

    /** Clear the attempt counter for this key on success. */
    void recordSuccess(String key);
}
