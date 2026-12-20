package dev.tsk.payments.support;

import dev.tsk.payments.api.TskPayableResolver;
import dev.tsk.payments.model.Money;
import dev.tsk.payments.model.Payable;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.model.PaymentMode;
import dev.tsk.payments.process.TskPaymentEventPublisher;
import dev.tsk.payments.process.TskPaymentSettler;
import dev.tsk.payments.process.TskPaymentWebhookHandler;
import dev.tsk.payments.service.PayableResolvers;
import dev.tsk.payments.service.TskPaymentMethodPolicy;
import dev.tsk.payments.service.TskPaymentProviderRouter;
import dev.tsk.payments.service.TskPaymentIdGenerator;
import dev.tsk.payments.service.TskPaymentService;
import dev.tsk.payments.service.TskPaymentsToggle;
import dev.tsk.payments.store.InMemoryPaymentSettingStore;
import dev.tsk.payments.store.InMemoryPaymentStore;
import dev.tsk.payments.store.InMemoryWebhookEventStore;
import dev.tsk.payments.verify.TskPaymentVerifier;

import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Wires the real tsk-payments classes around fake gateways and in-memory stores. */
public class PaymentsFixture {

    /** Sells "credits": item id is the pack size, price 100 minor units per credit, in INR or USD. */
    public static final TskPayableResolver CREDITS = new TskPayableResolver() {
        @Override public boolean supports(String itemType) { return "credits".equals(itemType); }
        @Override public Optional<Payable> resolve(String itemType, String itemId, String currency, String buyerId) {
            if (!itemId.matches("\\d{1,4}")) return Optional.empty();
            String cur = currency == null ? "INR" : currency;
            if (!cur.equals("INR") && !cur.equals("USD")) return Optional.empty();
            return Optional.of(new Payable("credits", itemId, itemId + " credits",
                    new Money(cur, Long.parseLong(itemId) * 100), 3, Map.of("pack", itemId)));
        }
    };

    public final MutableClock clock = new MutableClock(Instant.parse("2026-12-17T10:00:00Z"));
    public final InMemoryPaymentStore store = new InMemoryPaymentStore();
    public final InMemoryWebhookEventStore events = new InMemoryWebhookEventStore();
    public final RecordingListener listener = new RecordingListener();
    public final List<FakeProvider> providers;
    public final TskPaymentProviderRouter router;
    public final TskPaymentService service;
    public final TskPaymentVerifier verifier;
    public final TskPaymentSettler settler;
    public final TskPaymentWebhookHandler webhooks;

    public PaymentsFixture(List<FakeProvider> providers, List<TskPaymentProviderRouter.Rule> rules, String defaultProvider,
                           boolean failover, int maxOpen) {
        this.providers = providers;
        this.router = new TskPaymentProviderRouter(List.copyOf(providers), rules, defaultProvider, failover);
        TskPaymentEventPublisher publisher = new TskPaymentEventPublisher(List.of(listener), event -> { });
        this.settler = new TskPaymentSettler(store, publisher, false, true, clock);
        this.service = new TskPaymentService(store, new PayableResolvers(List.of(CREDITS)), router,
                new TskPaymentMethodPolicy(EnumSet.allOf(PaymentMethod.class), true),
                new TskPaymentsToggle(false, true, new InMemoryPaymentSettingStore()), publisher,
                new TskPaymentService.Options("INR", PaymentMode.TEST, Duration.ofMinutes(30), Duration.ofMinutes(10), maxOpen,
                        "https://app.example/done", "https://app.example/failed"),
                new TskPaymentIdGenerator(), clock);
        this.verifier = new TskPaymentVerifier(router, store, events, Duration.ofMinutes(5), Duration.ofMinutes(2), true, clock);
        this.webhooks = new TskPaymentWebhookHandler(verifier, settler, events, clock);
    }

    public static PaymentsFixture single() {
        return new PaymentsFixture(List.of(new FakeProvider("fake")), List.of(), null, false, 5);
    }

    public FakeProvider provider(int i) {
        return providers.get(i);
    }
}
