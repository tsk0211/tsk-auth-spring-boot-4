package dev.tsk.payments.recurring;

/** Where the buyer goes to set up the subscription, and the gateway's reference for that step (session or subscription id). */
public record RecurringCheckout(String reference, String checkoutUrl) {
}
