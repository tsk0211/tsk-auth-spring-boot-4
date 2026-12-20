package dev.tsk.auth.mailer.alert;

import dev.tsk.auth.core.port.AuthEventPublisher;

import java.util.function.Supplier;

/**
 * Decorates an existing {@link AuthEventPublisher} (Kafka, DB-notifications, audit, the no-op default...) so
 * event mail is produced <i>in addition to</i> whatever it already does.
 *
 * Every other module registers its publisher {@code @ConditionalOnMissingBean(AuthEventPublisher.class)}, so a
 * publisher bean of our own would switch all of them off. Decorating keeps them working.
 */
public class CompositeAuthEventPublisher implements AuthEventPublisher {

    private final AuthEventPublisher delegate;
    private final Supplier<EventMailDispatcher> dispatcher;

    public CompositeAuthEventPublisher(AuthEventPublisher delegate, Supplier<EventMailDispatcher> dispatcher) {
        this.delegate = delegate;
        this.dispatcher = dispatcher;
    }

    @Override
    public void publish(AuthEvent event) {
        try {
            delegate.publish(event);       // the original behaviour, including its own failures
        } finally {
            try {
                dispatcher.get().handle(event);   // never throws, never blocks
            } catch (RuntimeException ignored) {
                // mailing must never affect the auth flow that published the event
            }
        }
    }
}
