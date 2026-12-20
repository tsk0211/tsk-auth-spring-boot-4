package dev.tsk.payments.process;

import dev.tsk.payments.spi.WebhookRequest;

/**
 * Takes a webhook from the controller: verifies it, then settles the payment. Returns a short outcome
 * ({@code processed}, {@code duplicate}, {@code ignored}...); throws {@link dev.tsk.payments.verify.WebhookRejectedException}
 * when it is refused, and any other exception when processing failed and the gateway should retry.
 */
public interface PaymentWebhookHandler {

    String handle(String providerId, WebhookRequest request);
}
