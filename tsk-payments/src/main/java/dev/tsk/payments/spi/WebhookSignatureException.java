package dev.tsk.payments.spi;

/** The webhook's signature is missing or wrong, or it is too old: the request is refused and nothing changes. */
public class WebhookSignatureException extends RuntimeException {

    public WebhookSignatureException(String message) {
        super(message);
    }
}
