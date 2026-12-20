package dev.tsk.payments.verify;

/**
 * A webhook that is refused: nothing changes. {@code status} is the HTTP status to answer with; {@code code} is a short,
 * safe reason. A 4xx tells the gateway not to bother; a 409 or 5xx makes it retry later.
 */
public class WebhookRejectedException extends RuntimeException {

    private final int status;

    public WebhookRejectedException(int status, String code) {
        super(code);
        this.status = status;
    }

    public int status() {
        return status;
    }

    public String code() {
        return getMessage();
    }
}
