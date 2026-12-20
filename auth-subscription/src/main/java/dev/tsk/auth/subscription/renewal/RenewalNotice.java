package dev.tsk.auth.subscription.renewal;

import java.time.Instant;

/**
 * What a gateway reported about a subscription it renews, provider-neutral. {@code userId} and {@code planCode} come from
 * the metadata sent at checkout (signed by the gateway), and matter for {@code ACTIVATED}; later notices are matched by
 * {@code subscriptionRef}.
 */
public record RenewalNotice(String provider, Type type, String subscriptionRef, String userId, String planCode, Instant periodEnd,
                            Instant at) {

    public enum Type { ACTIVATED, RENEWED, PAYMENT_FAILED, CANCELLED }
}
