package dev.tsk.auth.core.model;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * One immutable version of a plan: its limits and features ({@link SubscriptionPlan}, whose id is the plan code) and its
 * prices. Editing a plan adds a version; existing versions never change, so a subscriber can stay on the one they bought.
 */
public record PlanVersion(String code, int version, SubscriptionPlan limits, List<PlanPrice> prices, String createdBy,
                          Instant createdAt) {

    public PlanVersion {
        if (code == null || code.isBlank()) throw new IllegalArgumentException("code is required");
        if (version <= 0) throw new IllegalArgumentException("version must be positive");
        if (limits == null) throw new IllegalArgumentException("limits are required");
        prices = prices == null ? List.of() : List.copyOf(prices);
    }

    public Optional<PlanPrice> price(String currency) {
        return prices.stream().filter(p -> p.isIn(currency)).findFirst();
    }

    public boolean isFree() {
        return prices.isEmpty();
    }
}
