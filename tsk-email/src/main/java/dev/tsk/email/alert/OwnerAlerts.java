package dev.tsk.email.alert;

import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.sender.EmailFailure;
import dev.tsk.email.sender.EmailFailureListener;
import dev.tsk.email.sender.EmailSender;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * Mails the application's owner about trouble with outgoing mail ({@code tsk.email.alerts.to}): messages given up on,
 * bounces, a full or unreachable outbox, and a backlog that keeps growing.
 *
 * <p>Alerts go straight to the transport, not through the outbox, so they still go out when the outbox store is down.
 * At most one mail per {@code minInterval} is sent, carrying everything collected since the last one, so an outage
 * cannot flood the owner or use up the provider's quota. An alert that cannot be sent (the provider is what is broken)
 * is kept and sent once sending works again. Alerts carry only what an {@link EmailFailure} carries: a subject, a
 * masked address and a reason, never a code, a link or a full address.
 */
public class OwnerAlerts implements EmailFailureListener, AutoCloseable {

    /** The message type of alert mail. */
    public static final String TYPE = "OWNER_ALERT";

    private static final Logger log = LoggerFactory.getLogger(OwnerAlerts.class);

    private static final class Pending {
        int count;
        String latest;
    }

    private final String to;
    private final Duration minInterval;
    private final int backlogThreshold;
    private final EmailSender transport;
    private final LongSupplier backlog;
    private final Clock clock;
    private final Map<String, Pending> waiting = new LinkedHashMap<>();
    private Instant lastSentAt;
    private ScheduledExecutorService timer;

    /**
     * @param backlogThreshold alert when this many messages wait; 0 or less switches the check off
     * @param backlog          how many messages wait now; -1 when unknown
     */
    public OwnerAlerts(String to, Duration minInterval, int backlogThreshold, EmailSender transport, LongSupplier backlog,
                       Clock clock) {
        this.to = to;
        this.minInterval = minInterval;
        this.backlogThreshold = backlogThreshold;
        this.transport = transport;
        this.backlog = backlog == null ? () -> -1 : backlog;
        this.clock = clock;
    }

    @Override
    public void onFailure(EmailFailure f) {
        raise(title(f.reason()), "'" + f.subject() + "' to " + f.maskedRecipient() + " via " + f.provider() + ": " + f.reason());
    }

    private static String title(String reason) {
        if (reason == null) return "Email sending is failing";
        if (reason.startsWith("dead: expired")) return "An email expired before it could be sent";
        if (reason.startsWith("dead")) return "An email was not delivered";
        if (reason.startsWith("bounce")) return "An email bounced";
        if (reason.startsWith("queue-full")) return "The email outbox is full";
        if (reason.startsWith("store-unreachable")) return "The email outbox store is unreachable";
        return "Email sending is failing";
    }

    /** Records a problem. It is mailed at the next {@link #tick()} the interval allows. */
    public synchronized void raise(String title, String detail) {
        Pending p = waiting.computeIfAbsent(title, k -> new Pending());
        p.count++;
        p.latest = detail;
    }

    /** Checks the backlog and mails what is waiting, if the interval allows. Runs on the timer. */
    public void tick() {
        try {
            long n = backlog.getAsLong();
            if (backlogThreshold > 0 && n >= backlogThreshold) raise("Emails are piling up", n + " emails are waiting to be sent.");
        } catch (RuntimeException e) {
            raise("The email outbox store is unreachable", e.getClass().getSimpleName());
        }
        EmailMessage alert;
        Map<String, Pending> batch;
        Instant now = clock.instant();
        synchronized (this) {
            if (waiting.isEmpty() || (lastSentAt != null && now.isBefore(lastSentAt.plus(minInterval)))) return;
            batch = new LinkedHashMap<>(waiting);
            waiting.clear();
            alert = compose(batch);
        }
        try {
            transport.send(alert);   // outside the lock: a slow provider must not hold up the workers that report
            synchronized (this) { lastSentAt = now; }
        } catch (RuntimeException e) {
            log.error("[tsk-email] Could not send the owner alert ({}); will try again.", e.getClass().getSimpleName());
            synchronized (this) {
                batch.forEach((title, p) -> {
                    Pending merged = waiting.computeIfAbsent(title, k -> new Pending());
                    merged.count += p.count;
                    if (merged.latest == null) merged.latest = p.latest;
                });
            }
        }
    }

    private EmailMessage compose(Map<String, Pending> batch) {
        StringBuilder body = new StringBuilder("Your application reported problems with outgoing email.\n");
        batch.forEach((title, p) -> body.append('\n').append(title).append(" (").append(p.count).append("x)\n")
                .append("  Latest: ").append(p.latest).append('\n'));
        String first = batch.keySet().iterator().next();
        String subject = "[Email alert] " + first + (batch.size() > 1 ? " and " + (batch.size() - 1) + " more" : "");
        return EmailMessage.builder().type(TYPE).to(to).subject(subject).text(body.toString()).build();
    }

    /** Starts checking every {@code every}. */
    public synchronized void start(Duration every) {
        if (timer != null) return;
        timer = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "tsk-email-alerts");
            t.setDaemon(true);
            return t;
        });
        long ms = every.toMillis();
        timer.scheduleWithFixedDelay(() -> {
            try {
                tick();
            } catch (RuntimeException e) {
                log.warn("[tsk-email] Owner alert check failed: {}", e.getClass().getSimpleName());
            }
        }, ms, ms, TimeUnit.MILLISECONDS);
    }

    @Override
    public synchronized void close() {
        if (timer != null) {
            timer.shutdown();
            timer = null;
        }
    }
}
