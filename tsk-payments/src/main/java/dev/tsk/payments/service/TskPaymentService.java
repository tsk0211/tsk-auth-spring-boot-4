package dev.tsk.payments.service;

import dev.tsk.payments.model.Money;
import dev.tsk.payments.model.Payable;
import dev.tsk.payments.model.Payment;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.model.PaymentMode;
import dev.tsk.payments.model.PaymentStatus;
import dev.tsk.payments.port.PaymentIdGenerator;
import dev.tsk.payments.port.PaymentStore;
import dev.tsk.payments.process.PaymentEventPublisher;
import dev.tsk.payments.spi.PaymentProvider;
import dev.tsk.payments.spi.PaymentProviderException;
import dev.tsk.payments.spi.ProviderOrder;
import dev.tsk.payments.spi.ProviderOrderRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Default {@link PaymentService}. The amount comes only from the {@link PayableResolvers}. The payment is saved with its
 * provider before the gateway is called, so every gateway order traces back to one buyer and one item. With failover, a
 * gateway that refused to open an order is closed out first and a fresh payment is opened on the next one; after an unknown
 * outcome (a timeout) nothing moves, so a buyer is never charged twice.
 */
public class TskPaymentService implements PaymentService {

    private static final Logger log = LoggerFactory.getLogger(TskPaymentService.class);

    /** What the service needs from configuration. */
    public record Options(String defaultCurrency, PaymentMode mode, Duration checkoutExpiry, Duration qrExpiry,
                          int maxOpenPerBuyer, String successUrl, String failureUrl) { }

    private final PaymentStore store;
    private final PayableResolvers resolvers;
    private final PaymentProviderRouter router;
    private final PaymentMethodPolicy methods;
    private final PaymentsToggle toggle;
    private final PaymentEventPublisher publisher;
    private final Options options;
    private final PaymentIdGenerator ids;
    private final Clock clock;

    public TskPaymentService(PaymentStore store, PayableResolvers resolvers, PaymentProviderRouter router, PaymentMethodPolicy methods,
                             PaymentsToggle toggle, PaymentEventPublisher publisher, Options options, PaymentIdGenerator ids,
                             Clock clock) {
        this.store = store;
        this.resolvers = resolvers;
        this.router = router;
        this.methods = methods;
        this.toggle = toggle;
        this.publisher = publisher;
        this.options = options;
        this.ids = ids;
        this.clock = clock;
    }

    @Override
    public PaymentCreated createPayment(String buyerId, CreatePaymentRequest r) {
        if (!toggle.acceptingPayments()) throw new IllegalStateException("payments_disabled");
        if (buyerId == null || buyerId.isBlank()) throw new IllegalArgumentException("buyer_required");
        if (r == null || blank(r.itemType()) || blank(r.itemId())) throw new IllegalArgumentException("item_required");
        PaymentFlow flow = r.flow() == null ? PaymentFlow.CHECKOUT : r.flow();
        String currency = blank(r.currency()) ? options.defaultCurrency() : r.currency().trim();
        int quantity = r.quantity() == null ? 1 : r.quantity();
        Payable payable = resolvers.resolve(r.itemType().trim(), r.itemId().trim(), currency, buyerId);
        Money amount = payable.total(quantity);
        Instant now = clock.instant();
        if (options.maxOpenPerBuyer() > 0 && store.countOpen(buyerId, now) >= options.maxOpenPerBuyer()) {
            throw new IllegalStateException("too_many_open_payments");
        }
        List<PaymentProvider> candidates = router.route(amount.currency(), r.method(), flow);
        PaymentProviderException last = null;
        for (PaymentProvider provider : candidates) {
            try {
                return open(buyerId, payable, quantity, amount, flow, r.method(), provider);
            } catch (PaymentProviderException e) {
                last = e;
                if (e.orderMayExist()) break;
                log.warn("[tsk-payments] {} refused to open an order: {}", provider.id(), e.getMessage());
            }
        }
        throw last == null ? new PaymentProviderException("provider_error", false) : last;
    }

    private PaymentCreated open(String buyerId, Payable payable, int quantity, Money amount, PaymentFlow flow,
                                PaymentMethod method, PaymentProvider provider) {
        methods.checkFlow(flow, provider);
        Set<PaymentMethod> offered = methods.methodsFor(payable, method == null ? Set.of() : Set.of(method), provider);
        Instant now = clock.instant();
        Duration expiry = flow == PaymentFlow.QR ? options.qrExpiry() : options.checkoutExpiry();
        Payment payment = new Payment(ids.newPaymentId(), buyerId, payable.itemType(), payable.itemId(), quantity,
                payable.title(), amount, flow, offered, provider.id(), options.mode(), null, null, PaymentStatus.CREATED, null, null,
                now.plus(expiry), now, now, null, false, payable.attributes());
        store.insert(payment);
        ProviderOrder order;
        try {
            order = provider.createOrder(new ProviderOrderRequest(payment.id(), buyerId, amount,
                    blank(payable.title()) ? payable.itemType() + " " + payable.itemId() : payable.title(), flow, offered,
                    payment.expiresAt(), options.successUrl(), options.failureUrl()));
        } catch (RuntimeException e) {
            PaymentProviderException pe = e instanceof PaymentProviderException p ? p : new PaymentProviderException("provider_error", true, e);
            store.transition(payment.id(), Set.of(PaymentStatus.CREATED), PaymentStatus.FAILED, null,
                    pe.orderMayExist() ? "provider_outcome_unknown" : "provider_refused", clock.instant());
            throw pe;
        }
        Instant expiresAt = order.expiresAt() == null ? payment.expiresAt() : order.expiresAt();
        if (!store.markPending(payment.id(), order.providerOrderId(), order.checkoutUrl(), order.qrImageUrl(), expiresAt, clock.instant())) {
            closeQuietly(provider, order.providerOrderId(), flow);
            throw new IllegalStateException("payment_changed_meanwhile");
        }
        return new PaymentCreated(payment.withOrder(order.providerOrderId(), order.checkoutUrl(), order.qrImageUrl(), expiresAt,
                clock.instant()), order.clientData());
    }

    @Override
    public Optional<Payment> getStatus(String paymentId, String buyerId) {
        if (paymentId == null || buyerId == null) return Optional.empty();
        return store.find(paymentId).filter(p -> buyerId.equals(p.buyerId()));
    }

    @Override
    public Optional<Payment> cancel(String paymentId, String buyerId) {
        Optional<Payment> found = getStatus(paymentId, buyerId);
        if (found.isEmpty()) return found;
        Payment p = found.get();
        if (!p.status().isOpen()) throw new IllegalStateException("payment_not_open");
        if (p.providerOrderId() != null) {
            PaymentProvider provider = router.provider(p.provider()).orElseThrow(() -> new IllegalStateException("provider_disabled"));
            provider.cancelOrder(p.providerOrderId(), p.flow());
        }
        if (store.transition(p.id(), PaymentStatus.OPEN, PaymentStatus.CANCELLED, null, "cancelled_by_buyer", clock.instant())) {
            store.find(p.id()).ifPresent(publisher::closed);
        }
        return store.find(p.id());
    }

    @Override
    public List<Payment> history(String buyerId, int limit) {
        return store.forBuyer(buyerId, Math.min(Math.max(1, limit), 100));
    }

    private static void closeQuietly(PaymentProvider provider, String orderId, PaymentFlow flow) {
        try {
            provider.cancelOrder(orderId, flow);
        } catch (RuntimeException e) {
            log.warn("[tsk-payments] could not close {} order after a conflict: {}", provider.id(), e.getMessage());
        }
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }
}
