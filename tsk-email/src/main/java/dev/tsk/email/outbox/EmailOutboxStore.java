package dev.tsk.email.outbox;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Where outbox entries live. {@link InMemoryEmailOutboxStore} is the default; tsk-auth's JPA, MongoDB and Redis
 * adapters provide durable ones, chosen with {@code tsk.email.outbox.store}. Implement this and expose it as a bean
 * to use another store.
 *
 * <p>Every state change after {@link #claimDue} is conditional on the entry still being {@link OutboxStatus#SENDING}
 * under the same lease, so two instances sharing a store never both deliver or both update one entry. Delivery is
 * still <b>at least once</b>: a worker that dies after the transport accepted a message but before
 * {@link #markSent} leaves it to be sent again when the lease runs out.
 */
public interface EmailOutboxStore {

    /** Stores a new entry. @return false when the store is full and the entry was not kept. */
    boolean add(OutboxEntry entry);

    /**
     * Claims up to {@code limit} entries that are due at {@code now}: {@link OutboxStatus#PENDING} with
     * {@code nextAttemptAt <= now}, or {@link OutboxStatus#SENDING} whose lease ended. Claimed entries are
     * {@link OutboxStatus#SENDING} with {@code leaseUntil = now + lease}. Oldest due first.
     */
    List<OutboxEntry> claimDue(Instant now, int limit, Duration lease);

    /** The transport accepted the message. Clears the payload. @return false when the claim was lost. */
    boolean markSent(String id, Instant leaseUntil, Instant now);

    /** A failed attempt that will be retried at {@code nextAttemptAt}. @return false when the claim was lost. */
    boolean markRetry(String id, Instant leaseUntil, int attempts, Instant nextAttemptAt, String error, Instant now);

    /** Gives up on the entry. @return false when the claim was lost. */
    boolean markDead(String id, Instant leaseUntil, int attempts, String error, Instant now);

    /**
     * Records a bounce or complaint reported after sending. A {@link BounceType#HARD} bounce on an entry that is not
     * yet sent also stops it ({@link OutboxStatus#DEAD}). @return false when no such entry exists.
     */
    boolean recordBounce(String id, BounceType type, String reason, Instant now);

    Optional<OutboxEntry> find(String id);

    /** Dead entries, newest first. */
    List<OutboxEntry> findDead(int limit);

    /** Puts a dead entry that still has its payload back in the queue with a fresh attempt count. */
    boolean requeue(String id, Instant now);

    /** Removes sent and dead entries last updated before {@code cutoff}. @return how many were removed. */
    long purgeFinishedBefore(Instant cutoff);

    /** Entries waiting to be sent or being sent, for the backlog alert. @return -1 when the store cannot tell. */
    default long countWaiting() {
        return -1;
    }
}
