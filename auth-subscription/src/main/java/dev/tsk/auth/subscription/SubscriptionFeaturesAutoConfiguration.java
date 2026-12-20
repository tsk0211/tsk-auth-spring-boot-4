package dev.tsk.auth.subscription;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.core.port.SubscriptionStore;
import dev.tsk.auth.core.port.SubscriptionUpdatePort;
import dev.tsk.auth.core.port.UsageStore;
import dev.tsk.auth.subscription.enforce.EnforcementModeSource;
import dev.tsk.auth.subscription.entitle.Entitlements;
import dev.tsk.auth.subscription.entitle.PlanLimits;
import dev.tsk.auth.subscription.entitle.TskEntitlements;
import dev.tsk.auth.subscription.lifecycle.SubscriptionLifecycle;
import dev.tsk.auth.subscription.lifecycle.TskSubscriptionLifecycle;
import dev.tsk.auth.subscription.notify.PlanChangeNotifier;
import dev.tsk.auth.subscription.notify.SubscriptionNotifier;
import dev.tsk.auth.subscription.notify.TskPlanChangeNotifier;
import dev.tsk.auth.subscription.notify.TskSubscriptionNotifier;
import dev.tsk.auth.subscription.plan.TskPlanPermissions;
import dev.tsk.auth.subscription.quota.QuotaService;
import dev.tsk.auth.subscription.quota.TskQuotaService;
import dev.tsk.auth.subscription.renewal.BillingGateway;
import dev.tsk.auth.subscription.renewal.RenewalHandler;
import dev.tsk.auth.subscription.renewal.RenewalJob;
import dev.tsk.auth.subscription.renewal.TskRenewalHandler;
import dev.tsk.auth.subscription.renewal.TskRenewalJob;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;

import java.time.Clock;
import java.util.Optional;

/**
 * The subscription features over the stores: notices to users and admins, the plan-write permission, entitlements,
 * usage quotas, the user's own lifecycle (trial, checkout, plan change, cancel), gateway renewals and the renewal job.
 * The endpoints are in {@link SubscriptionWebConfiguration}. Every bean can be replaced by registering your own.
 */
@AutoConfiguration(afterName = {"dev.tsk.auth.subscription.SubscriptionStoreAutoConfiguration",
        "dev.tsk.auth.autoconfigure.AuthAutoConfiguration",
        "dev.tsk.auth.adapter.jpa.JpaAdapterAutoConfiguration",
        "dev.tsk.auth.adapter.mongo.MongoAdapterAutoConfiguration"})
@ConditionalOnProperty(prefix = "tsk.auth.subscription", name = "enabled", havingValue = "true")
public class SubscriptionFeaturesAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(SubscriptionNotifier.class)
    public TskSubscriptionNotifier tskSubscriptionNotifier(ObjectProvider<AuthEventPublisher> publisher, TskSubscriptionProperties props) {
        return new TskSubscriptionNotifier(event -> {
            AuthEventPublisher p = publisher.getIfUnique();
            if (p != null) p.publish(event);
        }, props.getRenewal().getPayUrl());
    }

    @Bean
    @ConditionalOnMissingBean(PlanChangeNotifier.class)
    @ConditionalOnBean({RolePermissionPort.class, RelationshipPort.class})
    public TskPlanChangeNotifier tskPlanChangeNotifier(ObjectProvider<RolePermissionPort> roles,
                                                       ObjectProvider<RelationshipPort> relationships,
                                                       ObjectProvider<AuthEventPublisher> publisher) {
        return new TskPlanChangeNotifier(roles.getIfUnique(), relationships.getIfUnique(), event -> {
            AuthEventPublisher p = publisher.getIfUnique();
            if (p != null) p.publish(event);
        }, Permission.parse(TskPlanPermissions.PLAN_WRITE));
    }

    @Bean
    @ConditionalOnMissingBean(TskPlanPermissions.class)
    @ConditionalOnBean(RolePermissionPort.class)
    public TskPlanPermissions tskPlanPermissions(ObjectProvider<RolePermissionPort> roles, TskSubscriptionProperties props) {
        return new TskPlanPermissions(roles.getIfUnique(), props.getAdmin().getGrantTo());
    }

    @Bean
    @ConditionalOnMissingBean(Entitlements.class)
    public TskEntitlements tskEntitlements(SubscriptionPort port, ObjectProvider<PlanLimits> limits, PlanCatalog catalog,
                                           EnforcementModeSource modes, TskSubscriptionProperties props) {
        PlanLimits fallback = info -> info.getPlanId() == null ? Optional.empty() : catalog.current(info.getPlanId()).map(PlanVersion::limits);
        return new TskEntitlements(port, limits.getIfAvailable(() -> fallback), catalog, modes, props.getFreePlan());
    }

    @Bean
    @ConditionalOnMissingBean(QuotaService.class)
    @ConditionalOnBean(UsageStore.class)
    public TskQuotaService tskQuotaService(UsageStore usage, Entitlements entitlements, SubscriptionStore store,
                                           EnforcementModeSource modes, SubscriptionNotifier notifier, ObjectProvider<Clock> clock) {
        return new TskQuotaService(usage, entitlements, store, modes, notifier, clock.getIfAvailable(Clock::systemUTC));
    }

    @Bean
    @ConditionalOnMissingBean(SubscriptionLifecycle.class)
    public TskSubscriptionLifecycle tskSubscriptionLifecycle(SubscriptionUpdatePort updates, PlanCatalog catalog,
                                                             ObjectProvider<BillingGateway> billing, SubscriptionNotifier notifier,
                                                             TskSubscriptionProperties props, ObjectProvider<Clock> clock) {
        return new TskSubscriptionLifecycle(updates, catalog, billing.getIfAvailable(), notifier, props.getFreePlan(),
                props.getCheckout().getSuccessUrl(), props.getCheckout().getCancelUrl(), clock.getIfAvailable(Clock::systemUTC));
    }

    @Bean
    @ConditionalOnMissingBean(RenewalHandler.class)
    public TskRenewalHandler tskRenewalHandler(SubscriptionStore store, SubscriptionUpdatePort updates,
                                               ObjectProvider<BillingGateway> billing, SubscriptionNotifier notifier,
                                               TskSubscriptionProperties props) {
        return new TskRenewalHandler(store, updates, billing.getIfAvailable(), notifier, props.getFreePlan());
    }

    @Bean
    @ConditionalOnMissingBean(RenewalJob.class)
    @ConditionalOnProperty(prefix = "tsk.auth.subscription.renewal", name = "job-enabled", havingValue = "true", matchIfMissing = true)
    public TskRenewalJob tskRenewalJob(SubscriptionStore store, SubscriptionUpdatePort updates, ObjectProvider<BillingGateway> billing,
                                       SubscriptionNotifier notifier, TskSubscriptionProperties props, ObjectProvider<Clock> clock) {
        TskSubscriptionProperties.Renewal r = props.getRenewal();
        return new TskRenewalJob(store, updates, billing.getIfAvailable(), notifier, props.getFreePlan(), r.getWait(),
                r.getRetryWindow(), r.getCheckInterval(), r.getBatchSize(), clock.getIfAvailable(Clock::systemUTC));
    }
}
