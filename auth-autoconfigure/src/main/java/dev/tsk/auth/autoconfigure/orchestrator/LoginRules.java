package dev.tsk.auth.autoconfigure.orchestrator;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.SubscriptionPort;

import java.util.Map;

/** Whether a user who proved who they are may get a session: subscription state and the concurrent-session caps. */
final class LoginRules {

    static final String SUSPENDED = "Account is suspended. Contact support.";
    private static final String NOT_ALLOWED = "Subscription expired or cancelled. Renew to continue.";

    private final SubscriptionPort subscriptionPort; // null if subscription disabled
    private final boolean subscriptionEnabled;
    private final SessionStore sessionStore;
    private final AfterCommitEvents events;
    /** Baseline concurrent-session cap, enforced regardless of whether the subscription module is enabled. 0 = unlimited. */
    private final int maxConcurrentSessions;

    LoginRules(SubscriptionPort subscriptionPort, boolean subscriptionEnabled, SessionStore sessionStore,
               AfterCommitEvents events, int maxConcurrentSessions) {
        this.subscriptionPort = subscriptionPort;
        this.subscriptionEnabled = subscriptionEnabled;
        this.sessionStore = sessionStore;
        this.events = events;
        this.maxConcurrentSessions = maxConcurrentSessions;
    }

    /**
     * M-4 fix: the subscription check run BEFORE an MFA challenge is issued, so a suspended user is rejected at once
     * instead of wasting a valid code. Returns a user-facing failure reason, or null if the login may go on.
     */
    String beforeMfa(BaseUser user, String providerType, String ipAddress) {
        if (subscriptionEnabled && subscriptionPort != null) {
            SubscriptionInfo sub = subscriptionPort.getForUser(user.getId());
            if (sub.isSuspended()) {
                sessionStore.revokeAllByUserId(user.getId());
                events.publish(AuthEvent.of(EventType.USER_SUSPENDED, user.getId(),
                        providerType, ipAddress, null, false));
                return SUSPENDED;
            }
            if (!sub.isLoginAllowed()) {
                return NOT_ALLOWED;
            }
        }
        return null;
    }

    /**
     * Subscription check (only when the subscription module is enabled) plus the baseline
     * concurrent-session cap — always enforced, independent of the subscription module, so a
     * security floor exists even with billing turned off entirely. The stricter of the two
     * limits wins. Returns a user-facing failure reason, or null if login may proceed.
     */
    String blockedReason(BaseUser user, String eventSource, String ipAddress) {
        long currentSessions = -1;
        if (subscriptionEnabled && subscriptionPort != null) {
            SubscriptionInfo sub = subscriptionPort.getForUser(user.getId());
            if (sub.isSuspended()) {
                sessionStore.revokeAllByUserId(user.getId()); // immediate revocation on suspension
                events.publish(AuthEvent.of(EventType.USER_SUSPENDED, user.getId(),
                        eventSource, ipAddress, null, false));
                return SUSPENDED;
            }
            if (!sub.isLoginAllowed()) {
                return NOT_ALLOWED;
            }
            currentSessions = activeSessions(user);
            if (!subscriptionPort.canCreateSession(user.getId(), (int) currentSessions)) {
                events.publish(AuthEvent.of(EventType.SUBSCRIPTION_LIMIT_REACHED, user.getId(), eventSource, ipAddress,
                        null, false, Map.of("limit", "sessions", "current", String.valueOf(currentSessions))));
                return "Session limit reached for your plan. Log out from another device.";
            }
        }
        if (maxConcurrentSessions > 0) {
            if (currentSessions < 0) {
                currentSessions = activeSessions(user);
            }
            if (currentSessions >= maxConcurrentSessions) {
                events.publish(AuthEvent.of(EventType.RATE_LIMITED, user.getId(), eventSource, ipAddress, null, false,
                        Map.of("limit", "session-cap", "max", String.valueOf(maxConcurrentSessions))));
                return "Maximum number of active sessions (" + maxConcurrentSessions +
                        ") reached. Log out from another device to continue.";
            }
        }
        return null;
    }

    private long activeSessions(BaseUser user) {
        return sessionStore.findAllByUserId(user.getId()).stream().filter(s -> !s.isInvalid()).count();
    }
}
