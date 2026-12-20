package dev.tsk.payments.port;

import dev.tsk.payments.model.Payment;
import dev.tsk.payments.model.PaymentStatus;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Where payments are kept: {@code memory} here, {@code jpa} in tsk-auth's auth-adapter-jpa, {@code mongo} in its
 * auth-adapter-mongo, or your own bean. Every change is conditional on the current status, so two events racing for the
 * same payment can't both win.
 */
public interface PaymentStore {

    void insert(Payment payment);

    /** CREATED to PENDING with the gateway order; {@code false} when the payment was no longer CREATED. */
    boolean markPending(String id, String providerOrderId, String checkoutUrl, String qrImageUrl, Instant expiresAt, Instant at);

    Optional<Payment> find(String id);

    /** The payment opened at {@code provider} as {@code providerOrderId}; both must match. */
    Optional<Payment> findByProviderOrder(String provider, String providerOrderId);

    /**
     * The paid payment whose gateway payment is {@code providerPaymentId} at {@code provider}. Refund and dispute events
     * name only the gateway payment, so they are matched this way.
     */
    Optional<Payment> findByProviderPayment(String provider, String providerPaymentId);

    /**
     * Moves the payment to {@code to} only if it is in one of {@code from}; {@code false} when it was not. {@code providerPaymentId}
     * and {@code reason} are stored when not {@code null}.
     */
    boolean transition(String id, Set<PaymentStatus> from, PaymentStatus to, String providerPaymentId, String reason, Instant at);

    /** Records a failed attempt on an open payment without closing it. */
    void noteFailure(String id, String reason, Instant at);

    void markGranted(String id, boolean granted, Instant at);

    /** Newest first. */
    List<Payment> forBuyer(String buyerId, int limit);

    /** Open payments of the buyer not yet expired at {@code now}. */
    int countOpen(String buyerId, Instant now);

    /** Open payments whose expiry has passed, oldest first. */
    List<Payment> findExpired(Instant now, int limit);

    /** Paid payments whose grant has not succeeded yet. */
    List<Payment> findUngranted(int limit);

    /** Newest first, for the admin list (for example everything waiting for a refund). */
    List<Payment> findByStatus(PaymentStatus status, int limit);
}
