package dev.tsk.email.sender;

/**
 * Called when a queued message could not be delivered or was dropped because the queue was full.
 * Delivery is fire-and-forget, so this is the only way an application learns about a lost message.
 * Exceptions thrown here are swallowed.
 */
@FunctionalInterface
public interface EmailFailureListener {
    void onFailure(EmailFailure failure);
}
