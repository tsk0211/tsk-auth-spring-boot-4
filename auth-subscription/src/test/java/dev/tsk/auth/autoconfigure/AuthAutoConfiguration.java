package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.port.SubscriptionPort;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * Test stand-in with the real core auto-configuration's name and its fallback: it registers a do-nothing
 * SubscriptionPort when none exists yet. This module does not depend on auth-autoconfigure, so the stand-in lets the test
 * check that this module's auto-configuration is ordered before the core (by name the core sorts first).
 */
@AutoConfiguration
public class AuthAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(SubscriptionPort.class)
    public SubscriptionPort noOpSubscriptionPort() {
        return new SubscriptionPort() {
            @Override public SubscriptionInfo getForUser(String userId) { return SubscriptionInfo.freeTier(userId); }
            @Override public boolean canCreateSession(String userId, int currentSessionCount) { return true; }
        };
    }
}
