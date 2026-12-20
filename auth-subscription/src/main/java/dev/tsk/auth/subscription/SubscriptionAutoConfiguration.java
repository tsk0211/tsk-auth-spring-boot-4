package dev.tsk.auth.subscription;

import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.core.port.SubscriptionStore;
import dev.tsk.auth.subscription.enforce.EnforcementModeSource;
import dev.tsk.auth.subscription.enforce.EnforcementPolicy;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

import java.time.Clock;

/**
 * Registers the {@link SubscriptionPort} when {@code tsk.auth.subscription.enabled=true}: the database-backed
 * {@link TskSubscriptionService}, whose stores, catalog and enforcement beans come from
 * {@link SubscriptionStoreAutoConfiguration}. It replaces the core's free-tier port. Register your own
 * {@code SubscriptionPort} bean to decide subscriptions another way.
 */
// Before the core, which registers a free-tier SubscriptionPort when none exists yet; by name order it ran first and
// the plans were never applied.
@AutoConfiguration(beforeName = "dev.tsk.auth.autoconfigure.AuthAutoConfiguration")
@ConditionalOnProperty(prefix = "tsk.auth.subscription", name = "enabled", havingValue = "true")
@EnableConfigurationProperties(TskSubscriptionProperties.class)
public class SubscriptionAutoConfiguration {

    /**
     * Registered here, before the core's free-tier default; its collaborators are looked up when it is created, after
     * every auto-configuration has run, so the Mongo adapter's stores count too.
     */
    @Bean
    @ConditionalOnMissingBean(SubscriptionPort.class)
    public TskSubscriptionService tskSubscriptionService(ObjectProvider<SubscriptionStore> store, ObjectProvider<PlanCatalog> plans,
                                                         ObjectProvider<EnforcementPolicy> policy,
                                                         ObjectProvider<EnforcementModeSource> modes,
                                                         TskSubscriptionProperties props, ObjectProvider<Clock> clock) {
        SubscriptionStore s = store.getIfAvailable();
        if (s == null) {
            throw new IllegalStateException("[tsk-auth/subscription] needs a subscription store: add a JdbcTemplate "
                    + "(spring-boot-starter-jdbc) or the Mongo adapter, or register your own SubscriptionStore and PlanStore beans");
        }
        return new TskSubscriptionService(s, plans.getObject(), policy.getObject(), modes.getObject(), props.getPlanChangePolicy(),
                clock.getIfAvailable(Clock::systemUTC));
    }
}
