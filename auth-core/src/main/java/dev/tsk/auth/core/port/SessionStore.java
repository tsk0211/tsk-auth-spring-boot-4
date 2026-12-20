package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.AuthSessionModel;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Port for refresh token session management.
 * The auth module owns session lifecycle entirely.
 *
 * Session lifecycle:
 *   Login               → save()
 *   Token refresh       → touchLastActiveAt() + optionally save() (rotation)
 *   Single-device logout → revokeById()
 *   Logout all devices  → revokeAllByUserId()
 *   Logout other devices → revokeAllByUserIdExcept()
 *   Device list UI      → findAllByUserId()
 */
public interface SessionStore {

    AuthSessionModel save(AuthSessionModel session);

    /**
     * Inserts a brand-new record whose id was just generated. Unlike {@link #save}, which updates when
     * the id exists, this must fail rather than overwrite an existing record. The default falls back
     * to {@code save} so custom stores keep working; the JPA and Mongo adapters override it.
     */
    default AuthSessionModel create(AuthSessionModel session) {
        return save(session);
    }


    Optional<AuthSessionModel> findById(String id);

    /** All non-expired sessions for the user — used to render the "Your devices" list. */
    List<AuthSessionModel> findAllByUserId(String userId);

    /** Revoke all active sessions for a user — called on full logout. */
    void revokeAllByUserId(String userId);

    /** Revoke a single session — called on single-device logout. */
    void revokeById(String id);

    /**
     * Revoke all sessions for a user EXCEPT the one identified by currentSessionId.
     * Called by "log out of all other devices" feature.
     */
    void revokeAllByUserIdExcept(String userId, String currentSessionId);

    /**
     * Targeted update of lastActiveAt only — called on every successful token refresh.
     * Avoids the stale-write risk of a full read-modify-write cycle.
     */
    void touchLastActiveAt(String sessionId, Instant lastActiveAt);

    /**
     * Store geolocation JSON on a session row — called asynchronously after login so
     * it never adds latency to the auth flow. String is pre-serialized JSON.
     */
    void updateGeolocation(String sessionId, String geolocationJson);

    /**
     * Records what a refresh changes (new expiry and lifetime, rotation and activity time) on a session that is still
     * live, without touching anything else. Returns false when the session is revoked or gone, so a logout that lands
     * while a refresh is in flight is not undone by the refresh writing the whole row back.
     *
     * <p>The default reads, changes and saves the whole session (what a custom store did before this method existed);
     * the JPA and Mongo adapters override it with one conditional update.
     */
    default boolean recordRotation(String sessionId, Instant newExpiresAt, long refreshTtlMs, Instant now) {
        Optional<AuthSessionModel> found = findById(sessionId);
        if (found.isEmpty() || found.get().isRevoked()) return false;
        AuthSessionModel session = found.get();
        session.setExpiresAt(newExpiresAt);
        session.setRefreshTtlMs(refreshTtlMs);
        session.setRotatedAt(now);
        session.setLastActiveAt(now);
        save(session);
        return true;
    }

    /** True when this store can keep the refresh-token version itself ({@link #advanceRefreshVersion}). */
    default boolean supportsRefreshVersions() {
        return false;
    }

    /**
     * Atomically moves the session's refresh-token version to {@code presentedVersion + 1} if the stored version is not
     * already beyond {@code presentedVersion}. False means a newer token was issued since: the presented one was already
     * used, which is refresh-token reuse. A new session starts at version 0, as does a row from before versions existed
     * (so tokens issued under another detector are adopted rather than refused).
     */
    default boolean advanceRefreshVersion(String sessionId, long presentedVersion) {
        throw new UnsupportedOperationException("This SessionStore does not keep refresh-token versions; "
                + "set tsk.auth.session.reuse-detection to memory or redis, or use the JPA or Mongo adapter");
    }

    /**
     * True when the live session's newest refresh-token version is {@code presentedVersion + 1} and
     * {@link #advanceRefreshVersion} moved it there at or after {@code since}: the presented token was replaced a moment
     * ago, which is a concurrent or retried refresh rather than theft. Must read the newest committed row (the JPA and
     * Mongo adapters use a conditional write, which every database evaluates against it), because it is asked right
     * after a concurrent refresh that just committed. The default answers false: no grace.
     */
    default boolean wasRefreshVersionAdvancedSince(String sessionId, long presentedVersion, Instant since) {
        return false;
    }
}
