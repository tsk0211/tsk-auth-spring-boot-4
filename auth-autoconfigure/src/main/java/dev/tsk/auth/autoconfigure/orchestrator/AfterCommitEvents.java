package dev.tsk.auth.autoconfigure.orchestrator;

import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/** Sends the login flow's auth events, either at once or only once the current database transaction commits. */
final class AfterCommitEvents {

    private final AuthEventPublisher publisher;

    AfterCommitEvents(AuthEventPublisher publisher) {
        this.publisher = publisher;
    }

    /** Publishes straight away. */
    void publish(AuthEvent event) {
        publisher.publish(event);
    }

    /**
     * Publishes an auth event after the current DB transaction commits.
     * If no active transaction exists the event is published immediately.
     * This prevents orphaned Kafka messages when the DB commit fails after the send.
     */
    void publishAfterCommit(AuthEvent event) {
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    publisher.publish(event);
                }
            });
        } else {
            publisher.publish(event);
        }
    }
}
