package dev.tsk.auth.subscription.notify;

/**
 * Tells a user what happened to their subscription. The default publishes {@code SUBSCRIPTION_*} auth events, so the
 * notifications module shows them in the app and the mailer emails them (payment failed and removed always). Replace the
 * bean to send them another way. Implementations never throw.
 */
public interface SubscriptionNotifier {

    void started(String userId, String plan, boolean trial);

    void renewed(String userId, String plan);

    /** A renewal did not go through: the user is asked to pay again. */
    void paymentFailed(String userId, String plan);

    /** The paid plan was removed after the renewal still failed; the user is on the free plan. */
    void removed(String userId, String plan, String reason);

    void cancelled(String userId, String plan);

    void expired(String userId, String plan, String reason);

    void limitReached(String userId, String quota, long limit);
}
