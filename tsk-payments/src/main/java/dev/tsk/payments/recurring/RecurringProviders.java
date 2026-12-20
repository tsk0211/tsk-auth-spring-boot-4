package dev.tsk.payments.recurring;

import java.util.List;
import java.util.Optional;

/** The recurring billing gateways that are on, by id. */
public final class RecurringProviders {

    private final List<RecurringProvider> providers;

    public RecurringProviders(List<RecurringProvider> providers) {
        this.providers = providers == null ? List.of() : List.copyOf(providers);
    }

    public Optional<RecurringProvider> get(String id) {
        return providers.stream().filter(p -> p.id().equals(id)).findFirst();
    }

    public List<RecurringProvider> all() {
        return providers;
    }
}
