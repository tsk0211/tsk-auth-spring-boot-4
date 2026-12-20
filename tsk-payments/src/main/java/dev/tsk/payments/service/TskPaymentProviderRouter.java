package dev.tsk.payments.service;

import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.spi.PaymentProvider;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Optional;

/**
 * Default {@link PaymentProviderRouter}: the first rule from {@code tsk.payments.routing} whose currency, method and flow
 * match, then {@code default-provider}, then the only enabled provider. A provider that can't take the currency or flow is
 * skipped.
 */
public class TskPaymentProviderRouter implements PaymentProviderRouter {

    /** One rule; {@code null} or {@code *} matches anything. */
    public record Rule(String currency, PaymentMethod method, PaymentFlow flow, String provider) { }

    private final Map<String, PaymentProvider> byId = new LinkedHashMap<>();
    private final List<Rule> rules;
    private final String defaultProvider;
    private final boolean failover;

    public TskPaymentProviderRouter(List<PaymentProvider> providers, List<Rule> rules, String defaultProvider, boolean failover) {
        for (PaymentProvider p : providers) {
            if (byId.putIfAbsent(p.id(), p) != null) throw new IllegalStateException("[tsk-payments] two providers named " + p.id());
        }
        if (byId.isEmpty()) {
            throw new IllegalStateException("[tsk-payments] tsk.payments.enabled=true but no provider is enabled: add tsk-payments-razorpay "
                    + "or tsk-payments-stripe and set its enabled property, or register a PaymentProvider bean");
        }
        this.rules = rules == null ? List.of() : List.copyOf(rules);
        for (Rule r : this.rules) known(r.provider(), "tsk.payments.routing");
        this.defaultProvider = defaultProvider == null || defaultProvider.isBlank() ? null : known(defaultProvider.trim(), "tsk.payments.default-provider");
        if (this.defaultProvider == null && this.rules.isEmpty() && byId.size() > 1) {
            throw new IllegalStateException("[tsk-payments] several providers are enabled " + byId.keySet()
                    + ": set tsk.payments.default-provider or tsk.payments.routing");
        }
        this.failover = failover;
    }

    @Override
    public List<PaymentProvider> route(String currency, PaymentMethod method, PaymentFlow flow) {
        List<PaymentProvider> out = new ArrayList<>();
        for (Rule r : rules) {
            if (matches(r.currency(), currency) && (r.method() == null || r.method() == method) && (r.flow() == null || r.flow() == flow)) {
                add(out, byId.get(r.provider()), currency, flow);
            }
        }
        if (defaultProvider != null) add(out, byId.get(defaultProvider), currency, flow);
        if (byId.size() == 1) add(out, byId.values().iterator().next(), currency, flow);
        if (out.isEmpty()) throw new NoSuchElementException("no_provider");
        return failover ? List.copyOf(out) : List.of(out.get(0));
    }

    @Override
    public Optional<PaymentProvider> provider(String id) {
        return Optional.ofNullable(id == null ? null : byId.get(id));
    }

    @Override
    public List<String> enabledIds() {
        return List.copyOf(byId.keySet());
    }

    private String known(String id, String property) {
        if (!byId.containsKey(id)) {
            throw new IllegalStateException("[tsk-payments] " + property + " names provider '" + id + "', which is not enabled; enabled: " + byId.keySet());
        }
        return id;
    }

    private static void add(List<PaymentProvider> out, PaymentProvider p, String currency, PaymentFlow flow) {
        if (p == null || out.contains(p) || !p.supports(flow)) return;
        if (!p.currencies().isEmpty() && p.currencies().stream().noneMatch(c -> c.equalsIgnoreCase(currency))) return;
        out.add(p);
    }

    private static boolean matches(String pattern, String value) {
        return pattern == null || pattern.isBlank() || "*".equals(pattern.trim())
                || (value != null && pattern.trim().toUpperCase(Locale.ROOT).equals(value.toUpperCase(Locale.ROOT)));
    }
}
