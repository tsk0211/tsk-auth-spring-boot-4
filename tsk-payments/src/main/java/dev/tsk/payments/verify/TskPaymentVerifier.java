package dev.tsk.payments.verify;

import dev.tsk.payments.model.Payment;
import dev.tsk.payments.port.PaymentStore;
import dev.tsk.payments.port.WebhookEventStore;
import dev.tsk.payments.service.PaymentProviderRouter;
import dev.tsk.payments.spi.PaymentEvent;
import dev.tsk.payments.spi.PaymentEventType;
import dev.tsk.payments.spi.PaymentProvider;
import dev.tsk.payments.spi.ProviderOrderStatus;
import dev.tsk.payments.spi.WebhookRequest;
import dev.tsk.payments.spi.WebhookSignatureException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/** Default {@link PaymentVerifier}. The event id is claimed last, only for an event that passed every other check. */
public class TskPaymentVerifier implements PaymentVerifier {

    private static final Logger log = LoggerFactory.getLogger(TskPaymentVerifier.class);

    private final PaymentProviderRouter router;
    private final PaymentStore payments;
    private final WebhookEventStore events;
    private final Duration tolerance;
    private final Duration processingTimeout;
    private final boolean gatewayRecheck;
    private final Clock clock;

    public TskPaymentVerifier(PaymentProviderRouter router, PaymentStore payments, WebhookEventStore events, Duration tolerance,
                              Duration processingTimeout, boolean gatewayRecheck, Clock clock) {
        this.router = router;
        this.payments = payments;
        this.events = events;
        this.tolerance = tolerance;
        this.processingTimeout = processingTimeout;
        this.gatewayRecheck = gatewayRecheck;
        this.clock = clock;
    }

    @Override
    public VerifiedEvent verify(String providerId, WebhookRequest request) {
        PaymentProvider provider = router.provider(providerId).orElseThrow(() -> new WebhookRejectedException(404, "unknown_provider"));
        PaymentEvent event;
        try {
            event = provider.parseWebhook(request);
        } catch (WebhookSignatureException e) {
            log.warn("[tsk-payments] refused a {} webhook: {}", provider.id(), e.getMessage());
            throw new WebhookRejectedException(401, "bad_signature");
        }
        Instant now = clock.instant();
        if (event.signedAt() != null && Duration.between(event.signedAt(), now).abs().compareTo(tolerance) > 0) {
            throw new WebhookRejectedException(401, "stale_signature");
        }
        if (event.eventId() == null || event.eventId().isBlank()) throw new WebhookRejectedException(400, "missing_event_id");
        if (event.type() == PaymentEventType.IGNORED) return VerifiedEvent.nothingToDo(provider, event, "event_not_used");
        Payment payment = locate(provider, event).orElse(null);
        if (payment == null) {
            log.info("[tsk-payments] {} event {} is for a payment this application did not open", provider.id(), event.eventId());
            return VerifiedEvent.nothingToDo(provider, event, "unknown_order");
        }
        boolean matches = amountMatches(event, payment);
        if (event.type() == PaymentEventType.SUCCEEDED && matches && gatewayRecheck) matches = recheck(provider, payment);
        if (!events.claim(provider.id(), event.eventId(), now, processingTimeout)) {
            return VerifiedEvent.nothingToDo(provider, event, "duplicate");
        }
        return new VerifiedEvent(provider, event, payment, matches, null);
    }

    /**
     * Finds the payment by what the event names, always together with the provider that received it: the gateway order
     * when there is one, or (for refunds and disputes only) the gateway payment recorded when it was paid.
     */
    private Optional<Payment> locate(PaymentProvider provider, PaymentEvent event) {
        if (event.providerOrderId() != null) {
            return payments.findByProviderOrder(provider.id(), event.providerOrderId())
                    .filter(p -> provider.id().equals(p.provider()) && event.providerOrderId().equals(p.providerOrderId()));
        }
        boolean afterPayment = event.type() == PaymentEventType.REFUNDED || event.type() == PaymentEventType.DISPUTED;
        if (!afterPayment || event.providerPaymentId() == null) return Optional.empty();
        return payments.findByProviderPayment(provider.id(), event.providerPaymentId())
                .filter(p -> provider.id().equals(p.provider()) && event.providerPaymentId().equals(p.providerPaymentId()));
    }

    private static boolean amountMatches(PaymentEvent event, Payment payment) {
        return switch (event.type()) {
            case SUCCEEDED -> payment.amount().sameAs(event.currency(), event.amountMinor());
            case REFUNDED, DISPUTED -> event.currency() == null
                    || (payment.amount().currency().equalsIgnoreCase(event.currency()) && event.amountMinor() <= payment.amount().amountMinor());
            default -> true;
        };
    }

    /** Asks the gateway whether the order is paid. Not paid yet: refuse with 409 so the gateway retries later. */
    private boolean recheck(PaymentProvider provider, Payment payment) {
        ProviderOrderStatus status = provider.fetchOrder(payment.providerOrderId(), payment.flow());
        if (status == null || !status.paid()) throw new WebhookRejectedException(409, "not_paid_at_gateway");
        return payment.amount().sameAs(status.currency(), status.amountMinor());
    }
}
