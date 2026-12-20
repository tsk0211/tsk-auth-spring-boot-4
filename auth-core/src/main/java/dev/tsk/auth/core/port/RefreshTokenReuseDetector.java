package dev.tsk.auth.core.port;

/**
 * Port for detecting refresh-token reuse. Refresh tokens are rotated on every use (see
 * AuthOrchestrator.refresh()) rather than only near expiry.
 *
 * Every issued refresh token carries a monotonically increasing "version" for its session
 * (embedded as a JWT claim, see TokenService#generateRefreshToken). Only the most recently
 * issued version may be redeemed. If an older version is presented, it means a refresh token
 * that was already superseded by a newer one is being used again — the classic signal that a
 * refresh token was stolen and both the attacker and the legitimate user now hold a copy.
 *
 * This is a separate, lightweight counter store — NOT the session table itself. It intentionally
 * knows nothing about expiry/revocation (SessionStore already owns that); it only answers
 * "is this the current version for this session, and if so, advance it."
 *
 * Default implementation: InMemoryRefreshTokenReuseDetector (single-instance).
 * For multi-instance / multi-domain deployments, provide a distributed implementation
 * (e.g. Redis-backed — see RedisRefreshTokenReuseDetector) as your own @Bean; the
 * @ConditionalOnMissingBean default backs off automatically.
 */
public interface RefreshTokenReuseDetector {

    /**
     * Atomically checks whether {@code presentedVersion} is still the current, unconsumed
     * version for {@code sessionId}, and if so advances the tracked version forward.
     *
     * A session with no tracked version yet (new session, or state lost e.g. after an
     * in-memory-implementation restart) accepts whatever version is first presented — this is
     * a known, documented trade-off for the non-distributed default; a persistent
     * implementation (Redis-backed or similar) does not have this gap in normal operation.
     *
     * @return true if presentedVersion was current (caller may proceed and issue
     *         presentedVersion + 1 as the new token's version); false if presentedVersion was
     *         stale — a reuse of an already-rotated-away refresh token was detected, and the
     *         caller should treat the whole session as compromised.
     */
    boolean tryAdvance(String sessionId, long presentedVersion);

    /**
     * Asked only after {@link #tryAdvance} has refused {@code presentedVersion}: true when that version was the current
     * one until a moment ago, i.e. the newest token for the session is {@code presentedVersion + 1} and it was issued
     * within this detector's grace window ({@code tsk.auth.session.refresh-reuse-grace}).
     *
     * <p>That is what a legitimate client looks like when two tabs refresh at once with the same token, or when it
     * retries a refresh whose response was lost: the server then issues another token at the current version instead
     * of treating the session as stolen. Outside the window, or for any older version, the answer is false and the
     * session is revoked as before. The check is decided on the server alone; nothing a client sends can widen it.
     *
     * <p>The default answers false (no grace), so a custom detector keeps its strict behaviour until it implements this.
     */
    default boolean isRecentlySuperseded(String sessionId, long presentedVersion) {
        return false;
    }

    /**
     * Forgets tracked state for a session — called when a session is revoked/logged out, so a
     * later session id (however unlikely to collide) never inherits stale version state.
     */
    void forget(String sessionId);
}
