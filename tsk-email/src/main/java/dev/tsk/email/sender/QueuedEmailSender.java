package dev.tsk.email.sender;

import dev.tsk.email.async.EmailAsyncExecutor;
import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.support.EmailAddresses;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Fire-and-forget wrapper: {@link #send} puts the message on a bounded in-memory queue and returns at
 * once. <b>Delivery is not guaranteed</b>: a full queue drops the message, a restart loses whatever is
 * queued, and a transport failure is reported only through the {@link EmailFailureListener} and the log.
 * Use a durable outbox or a managed provider (for example Amazon SES) when that is not acceptable.
 *
 * <p>The auto-configuration now uses {@link dev.tsk.email.outbox.OutboxEmailSender} instead, which retries and
 * can be made durable. This class stays for applications that build it themselves.
 */
public class QueuedEmailSender implements EmailSender {

    private static final Logger log = LoggerFactory.getLogger(QueuedEmailSender.class);

    private final EmailSender delegate;
    private final EmailAsyncExecutor executor;
    private final EmailFailureListener failureListener;

    public QueuedEmailSender(EmailSender delegate, EmailAsyncExecutor executor, EmailFailureListener failureListener) {
        this.delegate = delegate;
        this.executor = executor;
        this.failureListener = failureListener;
    }

    @Override
    public void send(EmailMessage message) {
        String description = "email '" + message.subject() + "' to " + EmailAddresses.mask(message.primaryRecipient());
        boolean queued = executor.submit(description, () -> {
            try {
                delegate.send(message);
            } catch (EmailDeliveryException e) {
                log.warn("[tsk-email] {}", e.getMessage());
                report(message, e.getMessage());
            } catch (RuntimeException e) {
                report(message, e.getClass().getSimpleName());
            }
        });
        if (!queued) report(message, "queue-full");
    }

    private void report(EmailMessage message, String reason) {
        if (failureListener == null) return;
        try {
            failureListener.onFailure(new EmailFailure(delegate.name(), reason, message.subject(),
                    EmailAddresses.mask(message.primaryRecipient())));
        } catch (RuntimeException ignored) {
            // A broken listener must never affect delivery.
        }
    }

    @Override
    public String name() {
        return delegate.name();
    }
}
