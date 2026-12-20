package dev.tsk.payments.autoconfigure;

import dev.tsk.payments.port.WebhookEventStore;
import dev.tsk.payments.recurring.RecurringProvider;
import dev.tsk.payments.recurring.RecurringProviders;
import dev.tsk.payments.recurring.RecurringWebhookHandler;
import dev.tsk.payments.recurring.TskRecurringListener;
import dev.tsk.payments.recurring.TskRecurringWebhookHandler;
import dev.tsk.payments.web.RecurringWebhookApi;
import dev.tsk.payments.web.TskRecurringWebhookController;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

/**
 * Recurring billing (gateway-managed subscriptions): the gateways that registered a {@link RecurringProvider}, the
 * webhook handler that passes their events to every {@link TskRecurringListener}, and its endpoint. Every bean can be
 * replaced.
 */
@Configuration(proxyBeanMethods = false)
class TskRecurringConfiguration {

    @Bean
    @ConditionalOnMissingBean
    RecurringProviders tskRecurringProviders(ObjectProvider<RecurringProvider> providers) {
        return new RecurringProviders(providers.orderedStream().toList());
    }

    @Bean
    @ConditionalOnMissingBean
    RecurringWebhookHandler tskRecurringWebhookHandler(RecurringProviders providers, ObjectProvider<TskRecurringListener> listeners,
                                                       ObjectProvider<WebhookEventStore> events, TskPaymentsProperties props) {
        return new TskRecurringWebhookHandler(providers, listeners.orderedStream().toList(), events.getObject(),
                props.getWebhook().getProcessingTimeout(), props.getWebhook().getTolerance(), Clock.systemUTC());
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(name = "org.springframework.web.bind.annotation.RestController")
    static class Web {

        @Bean
        @ConditionalOnMissingBean(RecurringWebhookApi.class)
        TskRecurringWebhookController tskRecurringWebhookController(RecurringWebhookHandler handler, TskPaymentsProperties props) {
            return new TskRecurringWebhookController(handler, props.getWebhook().getMaxBodySize());
        }
    }
}
