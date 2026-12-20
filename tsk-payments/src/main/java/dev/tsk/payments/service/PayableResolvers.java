package dev.tsk.payments.service;

import dev.tsk.payments.api.TskPayableResolver;
import dev.tsk.payments.model.Payable;

import java.util.List;
import java.util.NoSuchElementException;

/** Finds the {@link TskPayableResolver} for an item type and checks that what it returns is the item asked for. */
public class PayableResolvers {

    private final List<TskPayableResolver> resolvers;

    public PayableResolvers(List<TskPayableResolver> resolvers) {
        this.resolvers = resolvers == null ? List.of() : List.copyOf(resolvers);
    }

    public Payable resolve(String itemType, String itemId, String currency, String buyerId) {
        for (TskPayableResolver r : resolvers) {
            if (!r.supports(itemType)) continue;
            Payable p = r.resolve(itemType, itemId, currency, buyerId).orElse(null);
            if (p == null) continue;
            if (!itemType.equals(p.itemType()) || !itemId.equals(p.itemId())) {
                throw new IllegalStateException("[tsk-payments] " + r.getClass().getName() + " returned a different item than asked for");
            }
            if (currency != null && !currency.equalsIgnoreCase(p.unitPrice().currency())) continue;
            return p;
        }
        throw new NoSuchElementException("unknown_item");
    }

    public boolean isEmpty() {
        return resolvers.isEmpty();
    }
}
