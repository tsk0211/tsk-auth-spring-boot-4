package dev.tsk.auth.events;

/** An event a listener could not read or a handler could not process; brokers that can retry will. */
public class TskEventDeliveryException extends RuntimeException {

    public TskEventDeliveryException(String message, Throwable cause) {
        super(message, cause);
    }
}
