package dev.tsk.auth.core.model;

import java.util.Locale;
import java.util.Map;

/**
 * One price of a plan version. Money is a whole number of the currency's minor unit (paise, cents), never a floating
 * point number. {@code intervalCount} is how many intervals one payment buys (1 month, 3 months, 1 year).
 * {@code providerPlanIds} holds, per payment provider ({@code stripe}, {@code razorpay}), the id of the recurring price or
 * plan tsk-auth created there for this price; the plan code and version here stay the source of truth.
 */
public record PlanPrice(String currency, long amountMinor, BillingInterval interval, int intervalCount,
                        Map<String, String> providerPlanIds) {

    public PlanPrice(String currency, long amountMinor, BillingInterval interval, int intervalCount) {
        this(currency, amountMinor, interval, intervalCount, Map.of());
    }

    public PlanPrice {
        if (currency == null || !currency.matches("[A-Za-z]{3}")) {
            throw new IllegalArgumentException("currency must be a three-letter ISO 4217 code");
        }
        if (amountMinor <= 0) throw new IllegalArgumentException("amountMinor must be positive");
        if (interval == null) throw new IllegalArgumentException("interval is required");
        if (interval == BillingInterval.ONE_TIME) intervalCount = 1;
        if (intervalCount <= 0) throw new IllegalArgumentException("intervalCount must be positive");
        currency = currency.toUpperCase(Locale.ROOT);
        providerPlanIds = providerPlanIds == null ? Map.of() : Map.copyOf(providerPlanIds);
    }

    /** The same price with the provider ids given. */
    public PlanPrice withProviderPlanIds(Map<String, String> ids) {
        return new PlanPrice(currency, amountMinor, interval, intervalCount, ids);
    }

    /** The id of this price at {@code provider}, or {@code null} when none was created there. */
    public String providerPlanId(String provider) {
        return provider == null ? null : providerPlanIds.get(provider);
    }

    public boolean isIn(String code) {
        return code != null && currency.equalsIgnoreCase(code);
    }
}
