package dev.tsk.email.outbox;

/** Where an outbox entry stands. */
public enum OutboxStatus {
    /** Waiting for its next attempt. */
    PENDING,
    /** Claimed by a worker until its lease ends; a crashed worker's entry becomes due again then. */
    SENDING,
    /** Handed to the transport. The body is cleared at this point. */
    SENT,
    /** Gave up: retries used up, a permanent rejection, or a hard bounce. Kept for inspection and requeue. */
    DEAD
}
