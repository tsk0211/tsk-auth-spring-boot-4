package dev.tsk.payments.process;

import dev.tsk.payments.model.Payment;
import dev.tsk.payments.model.PaymentStatus;
import dev.tsk.payments.port.PaymentStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Instant;
import java.util.EnumSet;
import java.util.Set;

/** Default {@link PaymentSettler}. */
public class TskPaymentSettler implements PaymentSettler {

    private static final Logger log = LoggerFactory.getLogger(TskPaymentSettler.class);
    private static final Set<PaymentStatus> CLOSED_UNPAID =
            Set.copyOf(EnumSet.of(PaymentStatus.CREATED, PaymentStatus.PENDING, PaymentStatus.EXPIRED, PaymentStatus.CANCELLED, PaymentStatus.FAILED));

    private final PaymentStore store;
    private final PaymentEventPublisher publisher;
    private final boolean revokeOnPartial;
    private final boolean revokeOnDispute;
    private final Clock clock;

    public TskPaymentSettler(PaymentStore store, PaymentEventPublisher publisher, boolean revokeOnPartial, boolean revokeOnDispute,
                             Clock clock) {
        this.store = store;
        this.publisher = publisher;
        this.revokeOnPartial = revokeOnPartial;
        this.revokeOnDispute = revokeOnDispute;
        this.clock = clock;
    }

    @Override
    public void paid(Payment p, String providerPaymentId, boolean amountMatches, Instant paidAt) {
        Instant now = clock.instant();
        if (!amountMatches) {
            flagRefund(p, providerPaymentId, "amount_mismatch", now);
            return;
        }
        if (p.status().isOpen() && !p.isExpiredAt(paidAt == null ? now : paidAt)) {
            if (store.transition(p.id(), PaymentStatus.OPEN, PaymentStatus.PAID, providerPaymentId, null, now)) {
                log.info("[tsk-payments] payment {} paid through {}", p.id(), p.provider());
                grant(p);
                return;
            }
            store.find(p.id()).ifPresent(fresh -> paid(fresh, providerPaymentId, true, paidAt));
            return;
        }
        switch (p.status()) {
            case PAID -> grant(p);
            case CREATED, PENDING, EXPIRED, CANCELLED, FAILED -> flagRefund(p, providerPaymentId, "paid_after_close", now);
            default -> log.info("[tsk-payments] payment {} is {}; a late success event changes nothing", p.id(), p.status());
        }
    }

    @Override
    public void refunded(Payment p, boolean full) {
        Instant now = clock.instant();
        if (p.status() == PaymentStatus.REFUND_DUE) {
            store.transition(p.id(), Set.of(PaymentStatus.REFUND_DUE), PaymentStatus.REFUNDED, null, null, now);
            return;
        }
        if (p.status() != PaymentStatus.PAID && p.status() != PaymentStatus.DISPUTED) return;
        if (!full && !revokeOnPartial) {
            log.info("[tsk-payments] payment {} partly refunded; the item stays granted (refunds.revoke-on-partial=false)", p.id());
            return;
        }
        if (store.transition(p.id(), Set.of(PaymentStatus.PAID, PaymentStatus.DISPUTED), PaymentStatus.REFUNDED, null,
                full ? "refunded" : "partly_refunded", now)) {
            revoke(p);
        }
    }

    @Override
    public void disputed(Payment p) {
        if (store.transition(p.id(), Set.of(PaymentStatus.PAID), PaymentStatus.DISPUTED, null, "chargeback", clock.instant()) && revokeOnDispute) {
            revoke(p);
        }
    }

    @Override
    public void expired(Payment p, String reason) {
        if (store.transition(p.id(), PaymentStatus.OPEN, PaymentStatus.EXPIRED, null, reason, clock.instant())) {
            store.find(p.id()).ifPresent(publisher::closed);
        }
    }

    @Override
    public void attemptFailed(Payment p, String reason) {
        if (p.status().isOpen()) store.noteFailure(p.id(), reason == null ? "attempt_failed" : reason, clock.instant());
    }

    @Override
    public void grant(Payment payment) {
        Payment p = store.find(payment.id()).orElse(payment);
        if (p.status() != PaymentStatus.PAID || p.granted()) return;
        publisher.paid(p);
        store.markGranted(p.id(), true, clock.instant());
    }

    private void revoke(Payment p) {
        Payment fresh = store.find(p.id()).orElse(p);
        if (!fresh.granted()) return;
        publisher.revoked(fresh);
        store.markGranted(fresh.id(), false, clock.instant());
    }

    private void flagRefund(Payment p, String providerPaymentId, String reason, Instant now) {
        if (store.transition(p.id(), CLOSED_UNPAID, PaymentStatus.REFUND_DUE, providerPaymentId, reason, now)) {
            store.find(p.id()).ifPresent(publisher::refundDue);
        } else if (p.status() == PaymentStatus.PAID) {
            log.error("[tsk-payments] payment {} is paid but {} reported {}; check it at the gateway", p.id(), p.provider(), reason);
        }
    }
}
