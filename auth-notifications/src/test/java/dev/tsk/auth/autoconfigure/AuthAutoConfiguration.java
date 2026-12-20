package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.core.port.AuthEventPublisher;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * Test stand-in with the real core auto-configuration's name and its fallback: it registers a do-nothing
 * AuthEventPublisher when none exists yet. This module does not depend on auth-autoconfigure, so the stand-in lets the test
 * check that this module's auto-configuration is ordered before the core (by name the core sorts first).
 */
@AutoConfiguration
public class AuthAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(AuthEventPublisher.class)
    public AuthEventPublisher authEventPublisher() {
        return event -> { };
    }
}
