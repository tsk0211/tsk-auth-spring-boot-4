package dev.tsk.auth.core.model;

import java.time.Instant;

/**
 * A change to one user's subscription, from an admin, a payment or the application itself. A {@code null} field means
 * "leave as it is". {@code renewal} says a new period was paid for (it moves the subscriber to the plan's current version
 * when the plan change policy is {@code on-renewal}). {@code eventAt} is when the change happened at its source.
 * {@code pendingPlan}, {@code paymentRetryAt} and the provider are cleared with their {@code clear...} flags.
 */
public record SubscriptionChange(String userId, String planCode, SubscriptionInfo.Status status, Instant periodEnd,
                                 boolean clearPeriodEnd, Boolean cancelAtPeriodEnd, String provider, String providerRef,
                                 boolean clearProvider, Instant eventAt, boolean renewal, String source, String actor,
                                 String reason, String pendingPlan, boolean clearPendingPlan, Instant paymentRetryAt,
                                 boolean clearPaymentRetry, Boolean trialUsed) {

    public SubscriptionChange {
        if (userId == null || userId.isBlank()) throw new IllegalArgumentException("userId is required");
        if (source == null || source.isBlank()) source = "application";
    }

    public static Builder forUser(String userId) {
        return new Builder(userId);
    }

    /** Readable construction: {@code SubscriptionChange.forUser(id).plan("pro").status(ACTIVE).source("admin").build()}. */
    public static final class Builder {
        private final String userId;
        private String planCode;
        private SubscriptionInfo.Status status;
        private Instant periodEnd;
        private boolean clearPeriodEnd;
        private Boolean cancelAtPeriodEnd;
        private String provider;
        private String providerRef;
        private boolean clearProvider;
        private Instant eventAt;
        private boolean renewal;
        private String source;
        private String actor;
        private String reason;
        private String pendingPlan;
        private boolean clearPendingPlan;
        private Instant paymentRetryAt;
        private boolean clearPaymentRetry;
        private Boolean trialUsed;

        private Builder(String userId) { this.userId = userId; }

        public Builder plan(String v)                     { this.planCode = v; return this; }
        public Builder status(SubscriptionInfo.Status v)  { this.status = v; return this; }
        public Builder periodEnd(Instant v)               { this.periodEnd = v; return this; }
        public Builder noPeriodEnd()                      { this.clearPeriodEnd = true; this.periodEnd = null; return this; }
        public Builder cancelAtPeriodEnd(Boolean v)       { this.cancelAtPeriodEnd = v; return this; }
        public Builder provider(String name, String ref)  { this.provider = name; this.providerRef = ref; return this; }
        public Builder noProvider()                       { this.clearProvider = true; this.provider = null; this.providerRef = null; return this; }
        public Builder eventAt(Instant v)                 { this.eventAt = v; return this; }
        public Builder renewal(boolean v)                 { this.renewal = v; return this; }
        public Builder source(String v)                   { this.source = v; return this; }
        public Builder actor(String v)                    { this.actor = v; return this; }
        public Builder reason(String v)                   { this.reason = v; return this; }
        public Builder pendingPlan(String v)              { this.pendingPlan = v; return this; }
        public Builder noPendingPlan()                    { this.clearPendingPlan = true; this.pendingPlan = null; return this; }
        public Builder paymentRetryAt(Instant v)          { this.paymentRetryAt = v; return this; }
        public Builder noPaymentRetry()                   { this.clearPaymentRetry = true; this.paymentRetryAt = null; return this; }
        public Builder trialUsed(Boolean v)               { this.trialUsed = v; return this; }

        public SubscriptionChange build() {
            return new SubscriptionChange(userId, planCode, status, periodEnd, clearPeriodEnd, cancelAtPeriodEnd, provider,
                    providerRef, clearProvider, eventAt, renewal, source, actor, reason, pendingPlan, clearPendingPlan,
                    paymentRetryAt, clearPaymentRetry, trialUsed);
        }
    }
}
