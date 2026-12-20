package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.RefreshTokenReuseDetector;
import dev.tsk.auth.core.port.SessionStore;

import java.time.Clock;
import java.time.Duration;

/**
 * Refresh-token reuse detection kept on the session row itself ({@code tsk.auth.session.reuse-detection=db}).
 *
 * <p>Correct with any number of instances and across restarts, and needs nothing but the database the sessions already
 * live in: the "current version" is a column moved by one conditional update, so of two requests presenting the same
 * token exactly one wins and the other is reuse. Costs one extra small UPDATE per refresh.
 */
public class SessionStoreRefreshTokenReuseDetector implements RefreshTokenReuseDetector {

    private final SessionStore sessions;
    private final Duration grace;
    private final Clock clock;

    public SessionStoreRefreshTokenReuseDetector(SessionStore sessions) {
        this(sessions, InMemoryRefreshTokenReuseDetector.DEFAULT_GRACE);
    }

    public SessionStoreRefreshTokenReuseDetector(SessionStore sessions, Duration grace) {
        this(sessions, grace, Clock.systemUTC());
    }

    SessionStoreRefreshTokenReuseDetector(SessionStore sessions, Duration grace, Clock clock) {
        if (!sessions.supportsRefreshVersions()) {
            throw new IllegalStateException("[tsk-auth] tsk.auth.session.reuse-detection=db needs a SessionStore that keeps "
                    + "refresh-token versions (the JPA and Mongo adapters do); " + sessions.getClass().getSimpleName() + " does not.");
        }
        this.sessions = sessions;
        this.grace = grace == null || grace.isNegative() ? Duration.ZERO : grace;
        this.clock = clock;
    }

    @Override
    public boolean tryAdvance(String sessionId, long presentedVersion) {
        return sessions.advanceRefreshVersion(sessionId, presentedVersion);
    }

    @Override
    public boolean isRecentlySuperseded(String sessionId, long presentedVersion) {
        return !grace.isZero()
                && sessions.wasRefreshVersionAdvancedSince(sessionId, presentedVersion, clock.instant().minus(grace));
    }

    @Override
    public void forget(String sessionId) {
        // nothing to forget: the version lives on the session row, which is revoked or expires with it
    }
}
