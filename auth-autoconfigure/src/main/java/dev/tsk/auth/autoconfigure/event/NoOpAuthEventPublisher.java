package dev.tsk.auth.autoconfigure.event;

import dev.tsk.auth.core.port.AuthEventPublisher;

/**
 * Default no-op event publisher. Replace with your own @Bean to handle auth events
 * (audit logging, rate limiting, SIEM integration, suspicious login detection, etc.)
 */
public class NoOpAuthEventPublisher implements AuthEventPublisher {

    @Override
    public void publish(AuthEvent event) {
        // intentionally empty
    }
}
