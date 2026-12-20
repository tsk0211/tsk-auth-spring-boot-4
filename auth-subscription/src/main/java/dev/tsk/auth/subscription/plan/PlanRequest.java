package dev.tsk.auth.subscription.plan;

import dev.tsk.auth.core.model.BillingInterval;
import dev.tsk.auth.core.model.PlanPrice;
import dev.tsk.auth.core.model.SubscriptionPlan;

import java.util.List;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Body of the plan admin endpoints: a plan's limits, features, usage quotas, trial length and prices. {@code code} is read
 * on create only; {@code status} ({@code DRAFT} by default, or {@code ACTIVE}) on create only. Money is in the currency's
 * minor unit (paise, cents). {@code quotas} maps a usage key to its limit per billing period (0 = unlimited).
 */
public record PlanRequest(String code, String name, String tier, Integer maxUsers, Integer maxSessions, Integer maxApiKeys,
                          List<String> features, Integer rateLimitRpm, Long storageMb, String support, List<Price> prices,
                          String status, Map<String, Long> quotas, Integer trialDays) {

    public record Price(String currency, Long amountMinor, String interval, Integer intervalCount) {

        PlanPrice toPrice() {
            if (amountMinor == null) throw new IllegalArgumentException("price amountMinor is required");
            if (interval == null) throw new IllegalArgumentException("price interval is required");
            BillingInterval i;
            try {
                i = BillingInterval.valueOf(interval.trim().toUpperCase(Locale.ROOT).replace('-', '_'));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("unknown interval: " + interval);
            }
            return new PlanPrice(currency, amountMinor, i, intervalCount == null ? 1 : intervalCount);
        }
    }

    /** The limits for plan {@code code}; a missing number means 0 (unlimited). */
    public SubscriptionPlan toLimits(String planCode) {
        if (name == null || name.isBlank()) throw new IllegalArgumentException("name is required");
        SubscriptionPlan p = new SubscriptionPlan();
        p.setId(planCode);
        p.setName(name.trim());
        p.setTier(tier);
        p.setMaxUsers(nonNegative("maxUsers", maxUsers));
        p.setMaxSessions(nonNegative("maxSessions", maxSessions));
        p.setMaxApiKeys(nonNegative("maxApiKeys", maxApiKeys));
        p.setFeatures(features == null ? List.of() : List.copyOf(features));
        p.setRateLimitRpm(nonNegative("rateLimitRpm", rateLimitRpm));
        if (storageMb != null && storageMb < 0) throw new IllegalArgumentException("storageMb must not be negative");
        p.setStorageMb(storageMb == null ? 0 : storageMb);
        p.setSupport(support);
        p.setQuotas(quotaLimits());
        p.setTrialDays(nonNegative("trialDays", trialDays));
        return p;
    }

    public List<PlanPrice> toPrices() {
        if (prices == null) return List.of();
        List<PlanPrice> list = prices.stream().map(Price::toPrice).toList();
        long currencies = list.stream().map(PlanPrice::currency).distinct().count();
        if (currencies != list.size()) throw new IllegalArgumentException("one price per currency");
        return list;
    }

    private Map<String, Long> quotaLimits() {
        if (quotas == null) return Map.of();
        Map<String, Long> out = new LinkedHashMap<>();
        quotas.forEach((key, limit) -> {
            if (key == null || key.isBlank()) throw new IllegalArgumentException("quota keys must not be blank");
            if (limit == null || limit < 0) throw new IllegalArgumentException("quota " + key + " must be 0 (unlimited) or more");
            out.put(key.trim(), limit);
        });
        return Map.copyOf(out);
    }

    private static int nonNegative(String field, Integer v) {
        if (v == null) return 0;
        if (v < 0) throw new IllegalArgumentException(field + " must not be negative");
        return v;
    }
}
