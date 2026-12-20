package dev.tsk.payments.store;

import dev.tsk.payments.model.Payment;
import dev.tsk.payments.model.PaymentStatus;
import dev.tsk.payments.port.PaymentStore;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.UnaryOperator;

/** Payments in memory, for tests and demos only ({@code tsk.payments.store=memory}): everything is lost on restart. */
public class InMemoryPaymentStore implements PaymentStore {

    private final Map<String, Payment> byId = new ConcurrentHashMap<>();

    @Override
    public void insert(Payment payment) {
        if (byId.putIfAbsent(payment.id(), payment) != null) throw new IllegalStateException("payment_exists");
    }

    @Override
    public boolean markPending(String id, String orderId, String checkoutUrl, String qrImageUrl, Instant expiresAt, Instant at) {
        return update(id, p -> p.status() == PaymentStatus.CREATED ? p.withOrder(orderId, checkoutUrl, qrImageUrl, expiresAt, at) : null);
    }

    @Override
    public Optional<Payment> find(String id) {
        return Optional.ofNullable(id == null ? null : byId.get(id));
    }

    @Override
    public Optional<Payment> findByProviderOrder(String provider, String providerOrderId) {
        return byId.values().stream()
                .filter(p -> provider.equals(p.provider()) && providerOrderId.equals(p.providerOrderId())).findFirst();
    }

    @Override
    public Optional<Payment> findByProviderPayment(String provider, String providerPaymentId) {
        return byId.values().stream()
                .filter(p -> provider.equals(p.provider()) && providerPaymentId.equals(p.providerPaymentId())).findFirst();
    }

    @Override
    public boolean transition(String id, Set<PaymentStatus> from, PaymentStatus to, String providerPaymentId, String reason, Instant at) {
        return update(id, p -> from.contains(p.status()) ? p.withStatus(to, providerPaymentId, reason, at) : null);
    }

    @Override
    public void noteFailure(String id, String reason, Instant at) {
        update(id, p -> p.status().isOpen() ? p.withStatus(p.status(), null, reason, at) : null);
    }

    @Override
    public void markGranted(String id, boolean granted, Instant at) {
        update(id, p -> p.withGranted(granted, at));
    }

    @Override
    public List<Payment> forBuyer(String buyerId, int limit) {
        return byId.values().stream().filter(p -> p.buyerId().equals(buyerId))
                .sorted(Comparator.comparing(Payment::createdAt).reversed()).limit(limit).toList();
    }

    @Override
    public int countOpen(String buyerId, Instant now) {
        return (int) byId.values().stream()
                .filter(p -> p.buyerId().equals(buyerId) && p.status().isOpen() && !p.isExpiredAt(now)).count();
    }

    @Override
    public List<Payment> findExpired(Instant now, int limit) {
        return byId.values().stream().filter(p -> p.status().isOpen() && p.isExpiredAt(now))
                .sorted(Comparator.comparing(Payment::expiresAt)).limit(limit).toList();
    }

    @Override
    public List<Payment> findUngranted(int limit) {
        return byId.values().stream().filter(p -> p.status() == PaymentStatus.PAID && !p.granted())
                .sorted(Comparator.comparing(Payment::updatedAt)).limit(limit).toList();
    }

    @Override
    public List<Payment> findByStatus(PaymentStatus status, int limit) {
        return byId.values().stream().filter(p -> p.status() == status)
                .sorted(Comparator.comparing(Payment::updatedAt).reversed()).limit(limit).toList();
    }

    /** Applies {@code change} atomically; it returns {@code null} to leave the payment as it is. */
    private boolean update(String id, UnaryOperator<Payment> change) {
        boolean[] changed = {false};
        byId.computeIfPresent(id, (k, p) -> {
            Payment next = change.apply(p);
            if (next == null) return p;
            changed[0] = true;
            return next;
        });
        return changed[0];
    }
}
