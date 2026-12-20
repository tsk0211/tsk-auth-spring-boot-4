package dev.tsk.email.outbox;

import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.sender.EmailSender;

/**
 * The {@link EmailSender} applications see when {@code tsk.email.async=true}: {@link #send} only stores the message
 * in the {@link EmailOutbox} and returns. Delivery, retries and dead-lettering happen in the outbox's workers.
 */
public class OutboxEmailSender implements EmailSender {

    private final EmailOutbox outbox;
    private final String name;

    public OutboxEmailSender(EmailOutbox outbox, String name) {
        this.outbox = outbox;
        this.name = name;
    }

    @Override
    public void send(EmailMessage message) {
        outbox.enqueue(message);
    }

    @Override
    public String name() {
        return name;
    }

    public EmailOutbox outbox() {
        return outbox;
    }
}
