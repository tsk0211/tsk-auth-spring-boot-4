package dev.tsk.auth.subscription.payments;

import dev.tsk.auth.subscription.renewal.RenewalHandler;
import dev.tsk.auth.subscription.renewal.RenewalNotice;
import dev.tsk.payments.recurring.RecurringEvent;
import dev.tsk.payments.recurring.TskRecurringListener;

/** Passes tsk-payments' recurring-billing events, already verified, to the subscription module's {@link RenewalHandler}. */
public class TskPlanRecurringListener implements TskRecurringListener {

    private final RenewalHandler handler;

    public TskPlanRecurringListener(RenewalHandler handler) {
        this.handler = handler;
    }

    @Override
    public void onEvent(String provider, RecurringEvent e) {
        RenewalNotice.Type type = switch (e.type()) {
            case ACTIVATED -> RenewalNotice.Type.ACTIVATED;
            case RENEWED -> RenewalNotice.Type.RENEWED;
            case PAYMENT_FAILED -> RenewalNotice.Type.PAYMENT_FAILED;
            case CANCELLED -> RenewalNotice.Type.CANCELLED;
            case IGNORED -> null;
        };
        if (type == null) return;
        handler.handle(new RenewalNotice(provider, type, e.subscriptionId(), e.userId(), e.planCode(), e.periodEnd(), e.occurredAt()));
    }
}
