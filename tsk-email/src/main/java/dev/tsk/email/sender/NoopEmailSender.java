package dev.tsk.email.sender;

import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.support.EmailAddresses;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** provider=none (the default): drops every message so flows that send email never fail for lack of a transport. */
public class NoopEmailSender implements EmailSender {

    private static final Logger log = LoggerFactory.getLogger(NoopEmailSender.class);

    public NoopEmailSender() {
        log.warn("[tsk-email] tsk.email.provider=none: emails are NOT being sent. "
                + "Set tsk.email.provider=smtp (and spring.mail.*) to enable delivery.");
    }

    @Override
    public void send(EmailMessage message) {
        log.warn("[tsk-email] Dropping email '{}' to {}: no email provider configured.",
                message.subject(), EmailAddresses.mask(message.primaryRecipient()));
    }

    @Override
    public String name() {
        return "none";
    }
}
