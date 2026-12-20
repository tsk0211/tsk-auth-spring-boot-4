package dev.tsk.auth.core.port;

/**
 * Port for delivering a text message. The SMS second factor calls it with the whole message (the code is in
 * the text). The default implementation only logs: nothing is sent until an app registers its own bean
 * (Twilio, AWS SNS, ...).
 *
 * <p>Implementations must not log the message or the number beyond a masked number: the message holds a
 * login code. Failures are thrown as unchecked exceptions that do not echo the number or the message.
 */
public interface SmsSender {

    /** @param phoneNumber the destination, E.164 ({@code +14155550123}) */
    void send(String phoneNumber, String message);
}
