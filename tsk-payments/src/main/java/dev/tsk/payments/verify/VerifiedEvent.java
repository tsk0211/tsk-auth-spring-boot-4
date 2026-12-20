package dev.tsk.payments.verify;

import dev.tsk.payments.model.Payment;
import dev.tsk.payments.spi.PaymentEvent;
import dev.tsk.payments.spi.PaymentProvider;

/**
 * The result of verifying a webhook. When {@code payment} is {@code null} the event is genuine but needs nothing done
 * ({@code note} says why: a duplicate, an unknown order, an event type not used). {@code amountMatches} is false when the
 * gateway reports a different amount or currency than the payment was created for.
 */
public record VerifiedEvent(PaymentProvider provider, PaymentEvent event, Payment payment, boolean amountMatches, String note) {

    public static VerifiedEvent nothingToDo(PaymentProvider provider, PaymentEvent event, String note) {
        return new VerifiedEvent(provider, event, null, true, note);
    }

    public boolean actionable() {
        return payment != null;
    }
}
