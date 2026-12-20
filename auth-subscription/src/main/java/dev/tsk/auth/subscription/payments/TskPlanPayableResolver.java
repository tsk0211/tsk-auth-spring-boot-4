package dev.tsk.auth.subscription.payments;

import dev.tsk.auth.core.model.PlanPrice;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.payments.api.TskPayableResolver;
import dev.tsk.payments.model.Money;
import dev.tsk.payments.model.Payable;

import java.util.Map;
import java.util.Optional;

/**
 * Prices a subscription plan for tsk-payments. The amount always comes from the plan's current version in the
 * {@link PlanCatalog}; nothing the client sends is trusted. Free and inactive plans are not for sale.
 */
public class TskPlanPayableResolver implements TskPayableResolver {

    public static final String ITEM_TYPE = "plan";
    static final String ATTR_PLAN_VERSION = "planVersion";
    static final String ATTR_INTERVAL = "interval";
    static final String ATTR_INTERVAL_COUNT = "intervalCount";

    private final PlanCatalog catalog;
    private final String itemType;

    public TskPlanPayableResolver(PlanCatalog catalog, String itemType) {
        this.catalog = catalog;
        this.itemType = itemType == null || itemType.isBlank() ? ITEM_TYPE : itemType.trim();
    }

    @Override
    public boolean supports(String type) {
        return itemType.equals(type);
    }

    @Override
    public Optional<Payable> resolve(String type, String itemId, String currency, String buyerId) {
        if (!supports(type) || itemId == null) return Optional.empty();
        boolean active = catalog.plan(itemId).map(p -> p.status() == PlanStatus.ACTIVE).orElse(false);
        if (!active) return Optional.empty();
        return catalog.current(itemId)
                .filter(v -> !v.isFree())
                .flatMap(v -> price(v, currency).map(p -> toPayable(v, p)));
    }

    private static Optional<PlanPrice> price(PlanVersion version, String currency) {
        if (currency != null && !currency.isBlank()) return version.price(currency);
        return version.prices().stream().findFirst();
    }

    private Payable toPayable(PlanVersion version, PlanPrice price) {
        Map<String, String> attrs = Map.of(
                ATTR_PLAN_VERSION, String.valueOf(version.version()),
                ATTR_INTERVAL, price.interval().name(),
                ATTR_INTERVAL_COUNT, String.valueOf(price.intervalCount()));
        return new Payable(itemType, version.code(), "Plan " + version.code(),
                new Money(price.currency(), price.amountMinor()), 1, attrs);
    }
}
