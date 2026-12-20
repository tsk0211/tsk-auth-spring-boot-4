package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.SubscriptionInfo;

/**
 * Port for per-user subscription checks.
 *
 * The consuming app implements this to integrate tsk-auth with their billing system.
 * Default: NoOpSubscriptionPort — always returns free-tier ACTIVE (never blocks login).
 *
 * When tsk.auth.subscription.enabled=true, this port is called:
 *   - On every login attempt, on both the plain and the MFA path (to check SUSPENDED/EXPIRED)
 *   - When an API key is created (see {@link #maxApiKeys})
 * It is NOT called on token refresh (a mid-session plan change takes effect at the next login) and NOT
 * on every API request — that would require DB access per request.
 *
 * <b>Plan changes happen in your billing system, not here.</b> tsk-auth never sees them, so publish the
 * SUBSCRIPTION_* events yourself through the {@code AuthEventPublisher} bean, e.g.
 * {@code publisher.publish(AuthEvent.of(EventType.SUBSCRIPTION_STARTED, userId, "billing", null, null, true))}.
 */
public interface SubscriptionPort {

    /**
     * Returns the subscription status for a user.
     * Must never throw — return SubscriptionInfo.freeTier(userId) on any error.
     */
    SubscriptionInfo getForUser(String userId);

    /**
     * Returns true if the user is allowed to create a new session.
     * Called during login after primary auth succeeds.
     *
     * @param userId            the authenticated user
     * @param currentSessionCount  number of existing non-revoked sessions
     */
    boolean canCreateSession(String userId, int currentSessionCount);

    /**
     * How many active API keys the user's plan allows. {@code OptionalInt.of(0)} means unlimited;
     * {@code OptionalInt.empty()} means "this port has no opinion" — the caller then applies its own
     * default (10). Default: no opinion, so existing implementations keep compiling.
     */
    default java.util.OptionalInt maxApiKeys(String userId) {
        return java.util.OptionalInt.empty();
    }
}
