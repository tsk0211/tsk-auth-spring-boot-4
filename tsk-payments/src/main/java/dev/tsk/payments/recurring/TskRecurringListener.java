package dev.tsk.payments.recurring;

/**
 * Your application implements this to act on recurring-billing events (auth-subscription brings one for its plans).
 * Called once per verified event; a failure is reported to the gateway, which delivers the event again.
 */
public interface TskRecurringListener {

    void onEvent(String provider, RecurringEvent event);
}
