package dev.tsk.email.outbox;

import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.sender.EmailDeliveryException;
import dev.tsk.email.sender.EmailFailure;
import dev.tsk.email.sender.EmailFailureListener;
import dev.tsk.email.sender.EmailSender;
import dev.tsk.email.support.EmailAddresses;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Stores each message before sending it, then delivers it from background workers with retries.
 *
 * <ul>
 *   <li>{@link #enqueue} writes the message to the {@link EmailOutboxStore} and returns its id at once.</li>
 *   <li>Workers claim due entries, hand them to the transport and record the result. A failed attempt is retried
 *       after the {@link RetryPolicy}'s backoff; a permanent rejection, or the last allowed attempt, makes the entry
 *       {@link OutboxStatus#DEAD} and tells the {@link EmailFailureListener}.</li>
 *   <li>{@link #recordBounce} records what a provider reports later (from your bounce webhook). Each message carries
 *       its outbox id in the {@value #ID_HEADER} header so a bounce can be matched to it.</li>
 * </ul>
 *
 * Delivery is at least once: see {@link EmailOutboxStore}.
 */
public class EmailOutbox implements AutoCloseable {

    /** Header carrying the outbox id, so a bounce notice can be matched to its entry. */
    public static final String ID_HEADER = "X-Tsk-Outbox-Id";

    private static final Logger log = LoggerFactory.getLogger(EmailOutbox.class);

    private final EmailOutboxStore store;
    private final EmailSender transport;
    private final RetryPolicy policy;
    private final EmailOutboxSettings settings;
    private final EmailFailureListener failureListener;
    private final Clock clock;
    private final EmailOutboxOptions options;
    private final AtomicBoolean wakePending = new AtomicBoolean();
    private final AtomicInteger threadNo = new AtomicInteger();
    private volatile ScheduledExecutorService workers;
    private final List<AutoCloseable> attached = new java.util.concurrent.CopyOnWriteArrayList<>();

    public EmailOutbox(EmailOutboxStore store, EmailSender transport, RetryPolicy policy, EmailOutboxSettings settings,
                       EmailFailureListener failureListener, Clock clock) {
        this(store, transport, policy, settings, failureListener, clock, EmailOutboxOptions.DEFAULT);
    }

    public EmailOutbox(EmailOutboxStore store, EmailSender transport, RetryPolicy policy, EmailOutboxSettings settings,
                       EmailFailureListener failureListener, Clock clock, EmailOutboxOptions options) {
        this.options = options == null ? EmailOutboxOptions.DEFAULT : options;
        this.store = store;
        this.transport = transport;
        this.policy = policy;
        this.settings = settings;
        this.failureListener = failureListener;
        this.clock = clock;
    }

    /** Starts the background workers. Without this, {@link #drainOnce()} is the only way entries are sent. */
    public synchronized void start() {
        if (workers != null) return;
        ScheduledExecutorService pool = Executors.newScheduledThreadPool(settings.threads(), r -> {
            Thread t = new Thread(r, "tsk-email-outbox-" + threadNo.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
        long poll = settings.pollInterval().toMillis();
        for (int i = 0; i < settings.threads(); i++) {
            pool.scheduleWithFixedDelay(this::drainQuietly, i * poll / settings.threads(), poll, TimeUnit.MILLISECONDS);
        }
        if (!settings.retention().isZero()) {
            pool.scheduleWithFixedDelay(this::purgeQuietly, 1, 60, TimeUnit.MINUTES);
        }
        workers = pool;
    }

    /** Closes {@code resource} together with the outbox, for helpers that live exactly as long, such as owner alerts. */
    public void attach(AutoCloseable resource) {
        attached.add(resource);
    }

    @Override
    public synchronized void close() {
        if (workers != null) {
            workers.shutdown();
            workers = null;
        }
        for (AutoCloseable r : attached) {
            try {
                r.close();
            } catch (Exception e) {
                log.debug("[tsk-email] Closing {} failed: {}", r.getClass().getSimpleName(), e.getClass().getSimpleName());
            }
        }
        attached.clear();
    }

    /**
     * Stores the message for delivery. @return its outbox id, or {@code null} when the store is full (the message is
     * then lost, and the failure listener is told).
     */
    public String enqueue(EmailMessage message) {
        String id = UUID.randomUUID().toString();
        EmailMessage tagged = message.toBuilder().header(ID_HEADER, id).build();
        String masked = EmailAddresses.mask(message.primaryRecipient());
        String payload = options.seal().seal(id, EmailMessageCodec.encode(tagged));
        OutboxEntry entry = OutboxEntry.pending(id, payload, message.type(), message.subject(), masked, now());
        boolean stored;
        try {
            stored = store.add(entry);
        } catch (RuntimeException e) {
            if (options.fallback() == null) throw e;
            sendDirectly(message, masked, e);
            return null;
        }
        if (!stored) {
            log.warn("[tsk-email] Email outbox is full: dropping '{}' to {}.", message.subject(), masked);
            report(message.subject(), masked, "queue-full");
            return null;
        }
        wake();
        return id;
    }

    /** The store is unreachable: one direct attempt in the background, without retries, rather than losing the message. */
    private void sendDirectly(EmailMessage message, String masked, RuntimeException cause) {
        log.error("[tsk-email] Email outbox store failed ({}); sending '{}' to {} directly, without retries.",
                cause.getClass().getSimpleName(), message.subject(), masked);
        report(message.subject(), masked, "store-unreachable: sending directly");
        boolean accepted = options.fallback().submit("direct email to " + masked, () -> {
            try {
                transport.send(message);
            } catch (RuntimeException e) {
                report(message.subject(), masked, "store-unreachable: direct send failed");
                throw e;
            }
        });
        if (!accepted) report(message.subject(), masked, "store-unreachable: dropped");
    }

    /** Asks a worker to look now instead of at the next poll. */
    private void wake() {
        ScheduledExecutorService pool = workers;
        if (pool == null || !wakePending.compareAndSet(false, true)) return;
        try {
            pool.execute(() -> {
                wakePending.set(false);
                drainQuietly();
            });
        } catch (RuntimeException e) {
            wakePending.set(false);
        }
    }

    /** Claims and processes due entries until none are left. @return how many were processed. */
    public int drainOnce() {
        int total = 0;
        while (true) {
            Instant now = now();
            List<OutboxEntry> batch = store.claimDue(now, settings.batchSize(), settings.lease());
            if (batch.isEmpty()) return total;
            for (OutboxEntry e : batch) process(e);
            total += batch.size();
        }
    }

    private void drainQuietly() {
        try {
            drainOnce();
        } catch (RuntimeException e) {
            log.warn("[tsk-email] Email outbox store failed: {}", e.getClass().getSimpleName());
        }
    }

    private void purgeQuietly() {
        try {
            long n = store.purgeFinishedBefore(now().minus(settings.retention()));
            if (n > 0) log.debug("[tsk-email] Removed {} finished outbox entries", n);
        } catch (RuntimeException e) {
            log.warn("[tsk-email] Email outbox purge failed: {}", e.getClass().getSimpleName());
        }
    }

    private void process(OutboxEntry e) {
        if (options.expiry().expired(e.type(), e.createdAt(), now())) {
            dead(e, e.attempts(), "expired");
            return;
        }
        int attempts = e.attempts() + 1;
        EmailMessage message;
        try {
            message = EmailMessageCodec.decode(options.seal().open(e.id(), e.payload()));
        } catch (RuntimeException ex) {
            dead(e, attempts, "unreadable-payload");
            return;
        }
        String error;
        boolean permanent;
        try {
            transport.send(message);
            if (!store.markSent(e.id(), e.leaseUntil(), now())) {
                log.warn("[tsk-email] Outbox entry {} was sent after its lease ended; it may be sent twice.", e.id());
            }
            return;
        } catch (EmailDeliveryException ex) {
            error = ex.getMessage();
            permanent = ex.permanent();
        } catch (RuntimeException ex) {
            error = transport.name() + ": " + ex.getClass().getSimpleName();
            permanent = false;
        }
        if (permanent || policy.exhausted(attempts)) {
            dead(e, attempts, error);
        } else {
            Instant next = now().plus(policy.delayAfter(attempts));
            log.warn("[tsk-email] Attempt {} of '{}' to {} failed ({}); next try at {}.",
                    attempts, e.subject(), e.maskedRecipient(), error, next);
            store.markRetry(e.id(), e.leaseUntil(), attempts, next, error, now());
        }
    }

    private void dead(OutboxEntry e, int attempts, String error) {
        if (store.markDead(e.id(), e.leaseUntil(), attempts, error, now())) {
            log.warn("[tsk-email] Gave up on '{}' to {} after {} attempt(s): {}", e.subject(), e.maskedRecipient(), attempts, error);
            report(e.subject(), e.maskedRecipient(), "dead: " + error);
        }
    }

    /** Records a bounce or complaint a provider reported for the message with this outbox id. */
    public boolean recordBounce(String id, BounceType type, String reason) {
        boolean known = store.recordBounce(id, type, reason, now());
        if (known && type != BounceType.SOFT) {
            store.find(id).ifPresent(e -> report(e.subject(), e.maskedRecipient(), "bounce: " + type));
        }
        return known;
    }

    public Optional<OutboxEntry> find(String id) {
        return store.find(id);
    }

    /** Messages that were given up on, newest first. */
    public List<OutboxEntry> deadLetters(int limit) {
        return store.findDead(limit);
    }

    /** Tries a dead message again from the start. @return false when it is unknown, not dead, or no longer has a body. */
    public boolean requeue(String id) {
        boolean ok = store.requeue(id, now());
        if (ok) wake();
        return ok;
    }

    private void report(String subject, String maskedRecipient, String reason) {
        if (failureListener == null) return;
        try {
            failureListener.onFailure(new EmailFailure(transport.name(), reason, subject, maskedRecipient));
        } catch (RuntimeException ignored) {
            // A broken listener must never affect delivery.
        }
    }

    /** Millisecond precision, which every store keeps, so the lease a worker holds compares equal to the stored one. */
    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MILLIS);
    }
}
