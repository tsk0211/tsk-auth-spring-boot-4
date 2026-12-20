package dev.tsk.auth.subscription;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.audit.AuditTrail;
import dev.tsk.auth.core.id.TskIdGenerator;
import dev.tsk.auth.core.port.IdGenerator;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.PlanStore;
import dev.tsk.auth.core.port.RuntimeSettingStore;
import dev.tsk.auth.core.port.SubscriptionStore;
import dev.tsk.auth.core.port.SubscriptionUpdatePort;
import dev.tsk.auth.core.port.UsageStore;
import dev.tsk.auth.subscription.enforce.EnforcementModeSource;
import dev.tsk.auth.subscription.enforce.EnforcementPolicy;
import dev.tsk.auth.subscription.enforce.TskEnforcementModes;
import dev.tsk.auth.subscription.enforce.TskEnforcementPolicy;
import dev.tsk.auth.subscription.notify.PlanChangeNotifier;
import dev.tsk.auth.subscription.plan.PlanAdmin;
import dev.tsk.auth.subscription.plan.TskFreePlan;
import dev.tsk.auth.subscription.plan.TskPlanAdmin;
import dev.tsk.auth.subscription.plan.TskPlanCatalog;
import dev.tsk.auth.subscription.renewal.BillingGateway;
import dev.tsk.auth.subscription.store.JdbcPlanStore;
import dev.tsk.auth.subscription.store.JdbcRuntimeSettingStore;
import dev.tsk.auth.subscription.store.JdbcSubscriptionStore;
import dev.tsk.auth.subscription.store.JdbcUsageStore;
import dev.tsk.auth.subscription.update.TskSubscriptionUpdater;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;

/**
 * Plans, subscriptions and usage in the database, the plan catalog, enforcement, the one update path, plan
 * administration and the free plan. Every bean can be replaced by registering your own. Stores: JDBC tables
 * (migrations V22, V24) when there is a JdbcTemplate, else the Mongo adapter's collections.
 */
@AutoConfiguration(afterName = {
        "org.springframework.boot.autoconfigure.jdbc.JdbcTemplateAutoConfiguration",
        "org.springframework.boot.autoconfigure.jdbc.DataSourceTransactionManagerAutoConfiguration",
        "dev.tsk.auth.autoconfigure.AuthAutoConfiguration",
        "dev.tsk.auth.adapter.mongo.MongoAdapterAutoConfiguration",
        "dev.tsk.auth.audit.AuditAutoConfiguration"})
@ConditionalOnProperty(prefix = "tsk.auth.subscription", name = "enabled", havingValue = "true")
public class SubscriptionStoreAutoConfiguration {

    /** The JDBC tables, when the application has a JdbcTemplate and no other store was registered (the Mongo adapter registers its own). */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.jdbc.core.JdbcTemplate")
    static class JdbcStores {

        @Bean
        @ConditionalOnMissingBean(PlanStore.class)
        @ConditionalOnBean(JdbcTemplate.class)
        public JdbcPlanStore tskJdbcPlanStore(JdbcTemplate jdbc, ObjectProvider<PlatformTransactionManager> tx,
                                              ObjectProvider<ObjectMapper> mapper) {
            PlatformTransactionManager tm = tx.getIfUnique();
            return new JdbcPlanStore(jdbc, tm == null ? null : new TransactionTemplate(tm), mapper.getIfAvailable(ObjectMapper::new));
        }

        @Bean
        @ConditionalOnMissingBean(SubscriptionStore.class)
        @ConditionalOnBean(JdbcTemplate.class)
        public JdbcSubscriptionStore tskJdbcSubscriptionStore(JdbcTemplate jdbc) {
            return new JdbcSubscriptionStore(jdbc);
        }

        @Bean
        @ConditionalOnMissingBean(RuntimeSettingStore.class)
        @ConditionalOnBean(JdbcTemplate.class)
        public JdbcRuntimeSettingStore tskJdbcRuntimeSettingStore(JdbcTemplate jdbc) {
            return new JdbcRuntimeSettingStore(jdbc);
        }

        @Bean
        @ConditionalOnMissingBean(UsageStore.class)
        @ConditionalOnBean(JdbcTemplate.class)
        public JdbcUsageStore tskJdbcUsageStore(JdbcTemplate jdbc) {
            return new JdbcUsageStore(jdbc);
        }
    }

    @Bean
    @ConditionalOnMissingBean(PlanCatalog.class)
    public TskPlanCatalog tskPlanCatalog(PlanStore store, TskSubscriptionProperties props, ObjectProvider<Clock> clock) {
        return new TskPlanCatalog(store, props.getCacheTtl(), clock.getIfAvailable(Clock::systemUTC));
    }

    @Bean
    @ConditionalOnMissingBean(EnforcementPolicy.class)
    public TskEnforcementPolicy tskEnforcementPolicy(TskSubscriptionProperties props) {
        return new TskEnforcementPolicy(props.getEnforcement().getGracePeriod(), props.getFreePlan());
    }

    @Bean
    @ConditionalOnMissingBean(EnforcementModeSource.class)
    public TskEnforcementModes tskEnforcementModes(TskSubscriptionProperties props, ObjectProvider<RuntimeSettingStore> settings) {
        TskSubscriptionProperties.Enforcement e = props.getEnforcement();
        return new TskEnforcementModes(e.getMode(), e.isRuntimeOverride(), settings.getIfAvailable());
    }

    @Bean
    @ConditionalOnMissingBean(SubscriptionUpdatePort.class)
    public TskSubscriptionUpdater tskSubscriptionUpdater(SubscriptionStore store, PlanCatalog plans, TskSubscriptionProperties props,
                                                         ObjectProvider<AuditTrail> audit, ObjectProvider<IdGenerator> ids,
                                                         ObjectProvider<Clock> clock) {
        return new TskSubscriptionUpdater(store, plans, props.getPlanChangePolicy(), audit.getIfAvailable(),
                ids.getIfAvailable(TskIdGenerator::new), clock.getIfAvailable(Clock::systemUTC));
    }

    @Bean
    @ConditionalOnMissingBean(PlanAdmin.class)
    public TskPlanAdmin tskPlanAdmin(PlanStore store, PlanCatalog plans, ObjectProvider<AuditTrail> audit,
                                     ObjectProvider<PlanChangeNotifier> notifier, ObjectProvider<BillingGateway> billing,
                                     TskSubscriptionProperties props, ObjectProvider<Clock> clock) {
        return new TskPlanAdmin(store, plans, audit.getIfAvailable(), notifier.getIfAvailable(), billing.getIfAvailable(),
                props.getFreePlan(), clock.getIfAvailable(Clock::systemUTC));
    }

    @Bean
    @ConditionalOnMissingBean(TskFreePlan.class)
    public TskFreePlan tskFreePlan(PlanStore store, PlanCatalog plans, TskSubscriptionProperties props, ObjectProvider<Clock> clock) {
        return new TskFreePlan(store, plans, props.getFreePlan(), clock.getIfAvailable(Clock::systemUTC));
    }
}
