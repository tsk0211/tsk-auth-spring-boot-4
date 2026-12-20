package dev.tsk.email.outbox;

/** What a provider reported about a message after it was sent. */
public enum BounceType {
    /** The address does not exist or refuses mail permanently. */
    HARD,
    /** A temporary problem at the receiving side (mailbox full, greylisting). */
    SOFT,
    /** The recipient marked the message as spam. */
    COMPLAINT
}
