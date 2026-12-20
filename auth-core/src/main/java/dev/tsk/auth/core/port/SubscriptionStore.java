package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.SubscriptionHistoryEntry;
import dev.tsk.auth.core.model.SubscriptionRecord;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/** Where each user's subscription and its history are kept. One subscription per user. */
public interface SubscriptionStore {

    Optional<SubscriptionRecord> find(String userId);

    /** {@code false} when the user already has one. The record's rowVersion is stored as given (1 for a new row). */
    boolean insert(SubscriptionRecord rec);

    /** Saves {@code rec} only if the stored row is still at {@code expectedRowVersion}; {@code rec} carries the next version. */
    boolean update(SubscriptionRecord rec, long expectedRowVersion);

    /** The subscription a payment provider knows as {@code providerRef}, for its renewal webhooks. */
    Optional<SubscriptionRecord> findByProvider(String provider, String providerRef);

    /**
     * Subscriptions whose period ended before {@code before} and that are not on {@code freePlan}, oldest end first, at
     * most {@code limit}: what the renewal job looks at.
     */
    List<SubscriptionRecord> findEnded(Instant before, String freePlan, int limit);

    void appendHistory(SubscriptionHistoryEntry entry);

    /** Newest first. */
    List<SubscriptionHistoryEntry> history(String userId, int limit);
}
