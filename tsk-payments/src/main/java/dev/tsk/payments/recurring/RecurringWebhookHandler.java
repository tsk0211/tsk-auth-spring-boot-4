package dev.tsk.payments.recurring;

import dev.tsk.payments.spi.WebhookRequest;

/** Verifies a recurring-billing webhook, makes it idempotent and hands it to the listeners. Returns a short status. */
public interface RecurringWebhookHandler {

    String handle(String providerId, WebhookRequest request);
}
