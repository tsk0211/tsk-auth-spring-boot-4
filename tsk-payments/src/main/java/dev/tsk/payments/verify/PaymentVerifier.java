package dev.tsk.payments.verify;

import dev.tsk.payments.spi.WebhookRequest;

/**
 * The one check every webhook passes, whatever the provider, before anything changes:
 * <ol>
 *   <li>the provider named in the URL is enabled, and the payment was opened at that provider with that gateway order;</li>
 *   <li>the signature is checked with that provider's own webhook secret;</li>
 *   <li>a signed timestamp is fresh, and the event is processed only once;</li>
 *   <li>the amount and currency equal what the payment was created for, exactly;</li>
 *   <li>for a success, the gateway is asked server to server that the order really is paid.</li>
 * </ol>
 * Throws {@link WebhookRejectedException} when the webhook must be refused.
 */
public interface PaymentVerifier {

    VerifiedEvent verify(String providerId, WebhookRequest request);
}
