package dev.tsk.auth.core.model;

import java.time.Instant;

/** One applied change to a subscription, kept as history: where it came from, who made it, and what moved. */
public record SubscriptionHistoryEntry(String id, String userId, Instant at, String source, String actor, String reason,
                                       String fromPlan, String toPlan, String fromStatus, String toStatus) {
}
