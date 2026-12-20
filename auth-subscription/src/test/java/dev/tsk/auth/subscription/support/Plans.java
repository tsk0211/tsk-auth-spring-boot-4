package dev.tsk.auth.subscription.support;

import dev.tsk.auth.core.model.BillingInterval;
import dev.tsk.auth.core.model.PlanPrice;
import dev.tsk.auth.core.model.PlanRecord;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.core.model.SubscriptionPlan;

import java.time.Instant;
import java.util.List;

/** Small builders for plans in tests. */
public final class Plans {

    public static final Instant T0 = Instant.parse("2026-12-01T00:00:00Z");

    private Plans() {
    }

    public static SubscriptionPlan limits(String code, int maxSessions, int maxApiKeys) {
        SubscriptionPlan p = new SubscriptionPlan();
        p.setId(code);
        p.setName(code.toUpperCase());
        p.setTier(code.toUpperCase());
        p.setMaxSessions(maxSessions);
        p.setMaxApiKeys(maxApiKeys);
        p.setFeatures(List.of("password_auth"));
        return p;
    }

    public static PlanRecord plan(String code, PlanStatus status, int current) {
        return new PlanRecord(code, status, current, T0);
    }

    /** A version with no price, such as the free plan's. */
    public static PlanVersion free(String code, int version, int maxSessions) {
        return new PlanVersion(code, version, limits(code, maxSessions, 0), List.of(), "system", T0.plusSeconds(version));
    }

    public static PlanVersion version(String code, int version, int maxSessions) {
        return new PlanVersion(code, version, limits(code, maxSessions, version), List.of(
                new PlanPrice("INR", 49_900, BillingInterval.MONTH, 1)), "admin", T0.plusSeconds(version));
    }
}
