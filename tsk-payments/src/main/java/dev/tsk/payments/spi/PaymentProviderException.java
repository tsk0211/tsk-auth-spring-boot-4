package dev.tsk.payments.spi;

/**
 * The gateway could not be reached or refused the request. {@code orderMayExist} is true when the outcome is unknown (for
 * example a timeout after the request was sent): the order may have been opened, so the payment is not moved to another
 * provider. The message is safe to log; it never holds a key.
 */
public class PaymentProviderException extends RuntimeException {

    private final boolean orderMayExist;

    public PaymentProviderException(String message, boolean orderMayExist) {
        super(message);
        this.orderMayExist = orderMayExist;
    }

    public PaymentProviderException(String message, boolean orderMayExist, Throwable cause) {
        super(message, cause);
        this.orderMayExist = orderMayExist;
    }

    public boolean orderMayExist() {
        return orderMayExist;
    }
}
