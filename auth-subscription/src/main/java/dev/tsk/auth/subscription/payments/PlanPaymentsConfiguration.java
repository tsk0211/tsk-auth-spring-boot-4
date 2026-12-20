package dev.tsk.auth.subscription.payments;

import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.SubscriptionUpdatePort;
import dev.tsk.auth.subscription.renewal.BillingGateway;
import dev.tsk.auth.subscription.renewal.RenewalHandler;
import dev.tsk.payments.recurring.RecurringProviders;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;

import java.time.Clock;

/**
 * Lets an app sell subscription plans through tsk-payments: one-time plan payments, and plans the gateways renew by
 * themselves (Stripe and Razorpay Subscriptions). Loads only when tsk-payments is on the classpath and both
 * {@code tsk.payments.enabled} and {@code tsk.payments.subscription-bridge} are true. Every bean can be replaced.
 */
@AutoConfiguration(afterName = {"dev.tsk.auth.subscription.SubscriptionStoreAutoConfiguration",
        "dev.tsk.auth.subscription.SubscriptionFeaturesAutoConfiguration"},
        beforeName = "dev.tsk.payments.autoconfigure.TskPaymentsAutoConfiguration")
@ConditionalOnClass(name = "dev.tsk.payments.api.TskPayableResolver")
@ConditionalOnProperty(prefix = "tsk.payments", name = {"enabled", "subscription-bridge"}, havingValue = "true")
@ConditionalOnBean({PlanCatalog.class, SubscriptionUpdatePort.class})
public class PlanPaymentsConfiguration {

    @Bean
    @ConditionalOnMissingBean(TskPlanPayableResolver.class)
    public TskPlanPayableResolver tskPlanPayableResolver(PlanCatalog catalog,
            @Value("${tsk.payments.subscription-item-type:plan}") String itemType) {
        return new TskPlanPayableResolver(catalog, itemType);
    }

    @Bean
    @ConditionalOnMissingBean(TskPlanPaymentListener.class)
    public TskPlanPaymentListener tskPlanPaymentListener(SubscriptionUpdatePort subscriptions,
            @Value("${tsk.payments.subscription-item-type:plan}") String itemType, ObjectProvider<Clock> clock) {
        return new TskPlanPaymentListener(subscriptions, itemType, clock.getIfAvailable(Clock::systemUTC));
    }

    /** Plans renewed by the gateways; the recurring providers themselves come from tsk-payments-stripe and -razorpay. */
    @Bean
    @ConditionalOnMissingBean(BillingGateway.class)
    public TskPaymentsBillingGateway tskPaymentsBillingGateway(ObjectProvider<RecurringProviders> providers, ObjectProvider<Clock> clock) {
        RecurringProviders p = providers.getIfAvailable(() -> new RecurringProviders(java.util.List.of()));
        return new TskPaymentsBillingGateway(p, clock.getIfAvailable(Clock::systemUTC));
    }

    @Bean
    @ConditionalOnMissingBean(TskPlanRecurringListener.class)
    @ConditionalOnBean(RenewalHandler.class)
    public TskPlanRecurringListener tskPlanRecurringListener(RenewalHandler handler) {
        return new TskPlanRecurringListener(handler);
    }
}
