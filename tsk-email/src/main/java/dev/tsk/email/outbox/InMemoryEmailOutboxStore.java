package dev.tsk.email.outbox;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * The default store: a bounded map in this JVM. Entries survive a failed attempt but <b>not a restart</b>, and are
 * not shared between instances. A sent entry is dropped at once; at most {@code capacity} entries wait or are being
 * sent, and at most {@code capacity} dead entries are kept (the oldest dead entry makes room for a new one).
 */
public class InMemoryEmailOutboxStore implements EmailOutboxStore {

    private final int capacity;
    private final Map<String, OutboxEntry> active = new LinkedHashMap<>();
    private final Map<String, OutboxEntry> dead = new LinkedHashMap<>();

    public InMemoryEmailOutboxStore(int capacity) {
        if (capacity < 1) throw new IllegalArgumentException("capacity must be at least 1");
        this.capacity = capacity;
    }

    @Override
    public synchronized boolean add(OutboxEntry entry) {
        if (active.size() >= capacity) return false;
        active.put(entry.id(), entry);
        return true;
    }

    @Override
    public synchronized List<OutboxEntry> claimDue(Instant now, int limit, Duration lease) {
        Instant until = now.plus(lease);
        List<OutboxEntry> due = active.values().stream()
                .filter(e -> isDue(e, now))
                .sorted(Comparator.comparing(InMemoryEmailOutboxStore::dueAt))
                .limit(limit)
                .toList();
        List<OutboxEntry> claimed = new ArrayList<>(due.size());
        for (OutboxEntry e : due) {
            OutboxEntry c = with(e, OutboxStatus.SENDING, e.payload(), e.attempts(), e.nextAttemptAt(), until, e.lastError(), now);
            active.put(c.id(), c);
            claimed.add(c);
        }
        return claimed;
    }

    static boolean isDue(OutboxEntry e, Instant now) {
        return (e.status() == OutboxStatus.PENDING && !e.nextAttemptAt().isAfter(now))
                || (e.status() == OutboxStatus.SENDING && e.leaseUntil() != null && !e.leaseUntil().isAfter(now));
    }

    private static Instant dueAt(OutboxEntry e) {
        return e.status() == OutboxStatus.SENDING ? e.leaseUntil() : e.nextAttemptAt();
    }

    private OutboxEntry claimed(String id, Instant leaseUntil) {
        OutboxEntry e = active.get(id);
        return e != null && e.status() == OutboxStatus.SENDING && Objects.equals(e.leaseUntil(), leaseUntil) ? e : null;
    }

    @Override
    public synchronized boolean markSent(String id, Instant leaseUntil, Instant now) {
        if (claimed(id, leaseUntil) == null) return false;
        active.remove(id);
        return true;
    }

    @Override
    public synchronized boolean markRetry(String id, Instant leaseUntil, int attempts, Instant nextAttemptAt, String error, Instant now) {
        OutboxEntry e = claimed(id, leaseUntil);
        if (e == null) return false;
        active.put(id, with(e, OutboxStatus.PENDING, e.payload(), attempts, nextAttemptAt, null, OutboxEntry.clip(error), now));
        return true;
    }

    @Override
    public synchronized boolean markDead(String id, Instant leaseUntil, int attempts, String error, Instant now) {
        OutboxEntry e = claimed(id, leaseUntil);
        if (e == null) return false;
        active.remove(id);
        putDead(with(e, OutboxStatus.DEAD, e.payload(), attempts, e.nextAttemptAt(), null, OutboxEntry.clip(error), now));
        return true;
    }

    private void putDead(OutboxEntry e) {
        dead.remove(e.id());
        while (dead.size() >= capacity) {
            dead.remove(dead.keySet().iterator().next());
        }
        dead.put(e.id(), e);
    }

    @Override
    public synchronized boolean recordBounce(String id, BounceType type, String reason, Instant now) {
        OutboxEntry e = active.get(id);
        if (e != null) {
            OutboxEntry b = withBounce(e, type, reason, now);
            if (type == BounceType.HARD) {
                active.remove(id);
                putDead(with(b, OutboxStatus.DEAD, b.payload(), b.attempts(), b.nextAttemptAt(), null,
                        OutboxEntry.clip("bounce:" + type), now));
            } else {
                active.put(id, b);
            }
            return true;
        }
        e = dead.get(id);
        if (e != null) {
            dead.put(id, withBounce(e, type, reason, now));
            return true;
        }
        return false; // sent entries are not kept in memory
    }

    @Override
    public synchronized Optional<OutboxEntry> find(String id) {
        return Optional.ofNullable(active.getOrDefault(id, dead.get(id)));
    }

    @Override
    public synchronized List<OutboxEntry> findDead(int limit) {
        List<OutboxEntry> all = new ArrayList<>(dead.values());
        all.sort(Comparator.comparing(OutboxEntry::updatedAt).reversed());
        return all.subList(0, Math.min(limit, all.size()));
    }

    @Override
    public synchronized boolean requeue(String id, Instant now) {
        OutboxEntry e = dead.get(id);
        if (e == null || e.payload() == null || active.size() >= capacity) return false;
        dead.remove(id);
        active.put(id, with(e, OutboxStatus.PENDING, e.payload(), 0, now, null, e.lastError(), now));
        return true;
    }

    @Override
    public synchronized long purgeFinishedBefore(Instant cutoff) {
        long before = dead.size();
        dead.values().removeIf(e -> e.updatedAt().isBefore(cutoff));
        return before - dead.size();
    }

    /** Entries waiting or being sent (for tests and metrics). */
    public synchronized int activeCount() {
        return active.size();
    }

    private static OutboxEntry with(OutboxEntry e, OutboxStatus status, String payload, int attempts, Instant next,
                                    Instant lease, String error, Instant now) {
        return new OutboxEntry(e.id(), status, payload, e.type(), e.subject(), e.maskedRecipient(), attempts, next, lease,
                error, e.bounceType(), e.bounceReason(), e.createdAt(), now);
    }

    private static OutboxEntry withBounce(OutboxEntry e, BounceType type, String reason, Instant now) {
        return new OutboxEntry(e.id(), e.status(), e.payload(), e.type(), e.subject(), e.maskedRecipient(), e.attempts(),
                e.nextAttemptAt(), e.leaseUntil(), e.lastError(), type, OutboxEntry.clip(reason), e.createdAt(), now);
    }

    @Override
    public synchronized long countWaiting() {
        return active.values().stream()
                .filter(e -> e.status() == OutboxStatus.PENDING || e.status() == OutboxStatus.SENDING).count();
    }
}
