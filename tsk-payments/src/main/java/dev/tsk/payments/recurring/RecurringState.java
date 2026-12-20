package dev.tsk.payments.recurring;

import java.time.Instant;

/** Where a gateway subscription stands now: whether it is paid up, and until when. */
public record RecurringState(String subscriptionId, Status status, Instant currentPeriodEnd) {

    /** {@code ACTIVE}: paid up. {@code PAST_DUE}: the last charge failed and the gateway may retry. {@code PENDING}: not started. */
    public enum Status { ACTIVE, PAST_DUE, CANCELLED, PENDING }

    public boolean paidUntil(Instant at) {
        return status == Status.ACTIVE && currentPeriodEnd != null && currentPeriodEnd.isAfter(at);
    }
}
