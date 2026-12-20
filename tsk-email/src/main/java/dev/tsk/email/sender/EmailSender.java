package dev.tsk.email.sender;

import dev.tsk.email.message.EmailMessage;

/** A transport that can put an {@link EmailMessage} on the wire. Implement this (and expose it as a bean) to add a provider. */
public interface EmailSender {

    /** @throws EmailDeliveryException on failure (the message is free of recipient, link and code). */
    void send(EmailMessage message);

    /** Short provider name used in logs and failures (for example "smtp"). */
    String name();
}
