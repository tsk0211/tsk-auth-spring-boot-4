package dev.tsk.payments.process;

import dev.tsk.payments.port.WebhookEventStore;
import dev.tsk.payments.spi.PaymentEvent;
import dev.tsk.payments.spi.WebhookRequest;
import dev.tsk.payments.verify.PaymentVerifier;
import dev.tsk.payments.verify.VerifiedEvent;

import java.time.Clock;

/** Default {@link PaymentWebhookHandler}. A failure marks the event failed, so the gateway's retry can claim it again. */
public class TskPaymentWebhookHandler implements PaymentWebhookHandler {

    private final PaymentVerifier verifier;
    private final PaymentSettler settler;
    private final WebhookEventStore events;
    private final Clock clock;

    public TskPaymentWebhookHandler(PaymentVerifier verifier, PaymentSettler settler, WebhookEventStore events, Clock clock) {
        this.verifier = verifier;
        this.settler = settler;
        this.events = events;
        this.clock = clock;
    }

    @Override
    public String handle(String providerId, WebhookRequest request) {
        VerifiedEvent v = verifier.verify(providerId, request);
        if (!v.actionable()) return v.note() == null ? "ignored" : v.note();
        PaymentEvent e = v.event();
        String provider = v.provider().id();
        try {
            switch (e.type()) {
                case SUCCEEDED -> settler.paid(v.payment(), e.providerPaymentId(), v.amountMatches(), e.occurredAt());
                case REFUNDED -> settler.refunded(v.payment(), e.fullRefund());
                case DISPUTED -> settler.disputed(v.payment());
                case EXPIRED -> settler.expired(v.payment(), "closed_at_gateway");
                case FAILED -> settler.attemptFailed(v.payment(), e.detail());
                default -> { }
            }
            events.markProcessed(provider, e.eventId(), clock.instant());
            return "processed";
        } catch (RuntimeException ex) {
            events.markFailed(provider, e.eventId(), ex.getClass().getSimpleName(), clock.instant());
            throw ex;
        }
    }
}
