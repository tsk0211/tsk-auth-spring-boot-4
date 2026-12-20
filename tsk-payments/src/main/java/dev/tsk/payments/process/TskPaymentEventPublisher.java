package dev.tsk.payments.process;

import dev.tsk.payments.api.PaymentLifecycleEvent;
import dev.tsk.payments.api.TskPaymentListener;
import dev.tsk.payments.model.Payment;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;

import java.util.List;
import java.util.function.Consumer;

/** Default {@link PaymentEventPublisher}. */
public class TskPaymentEventPublisher implements PaymentEventPublisher {

    private static final Logger log = LoggerFactory.getLogger(TskPaymentEventPublisher.class);

    private final List<TskPaymentListener> listeners;
    private final ApplicationEventPublisher events;

    public TskPaymentEventPublisher(List<TskPaymentListener> listeners, ApplicationEventPublisher events) {
        this.listeners = listeners == null ? List.of() : List.copyOf(listeners);
        this.events = events;
    }

    @Override
    public void paid(Payment payment) {
        boolean handled = false;
        for (TskPaymentListener l : listeners) {
            if (!l.supports(payment.itemType())) continue;
            l.onPaid(payment);
            handled = true;
        }
        if (!handled) log.warn("[tsk-payments] payment {} is paid but no TskPaymentListener handles item type '{}'", payment.id(), payment.itemType());
        publish(PaymentLifecycleEvent.Type.PAID, payment);
    }

    @Override
    public void revoked(Payment payment) {
        each(payment, l -> l.onRevoked(payment));
        publish(PaymentLifecycleEvent.Type.REVOKED, payment);
    }

    @Override
    public void closed(Payment payment) {
        each(payment, l -> l.onClosed(payment));
        publish(PaymentLifecycleEvent.Type.CLOSED, payment);
    }

    @Override
    public void refundDue(Payment payment) {
        log.warn("[tsk-payments] payment {} ({}) received money that was not accepted and needs a refund: {}",
                payment.id(), payment.provider(), payment.failureReason());
        each(payment, l -> l.onRefundDue(payment));
        publish(PaymentLifecycleEvent.Type.REFUND_DUE, payment);
    }

    private void each(Payment payment, Consumer<TskPaymentListener> call) {
        for (TskPaymentListener l : listeners) {
            if (!l.supports(payment.itemType())) continue;
            try {
                call.accept(l);
            } catch (RuntimeException e) {
                log.error("[tsk-payments] {} failed for payment {}: {}", l.getClass().getName(), payment.id(), e.toString());
            }
        }
    }

    private void publish(PaymentLifecycleEvent.Type type, Payment payment) {
        if (events == null) return;
        try {
            events.publishEvent(new PaymentLifecycleEvent(type, payment));
        } catch (RuntimeException e) {
            log.error("[tsk-payments] an event listener failed for payment {}: {}", payment.id(), e.toString());
        }
    }
}
