package dev.tsk.payments.stripe;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.payments.port.PaymentIdGenerator;
import dev.tsk.payments.service.TskPaymentIdGenerator;
import dev.tsk.payments.spi.http.GatewayClient;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

import java.time.Clock;

/**
 * Registers the Stripe provider when both {@code tsk.payments.enabled} and {@code tsk.payments.stripe.enabled} are true.
 * Startup fails with a clear message when the key or the webhook secret is missing. Replace the bean to change it.
 */
@AutoConfiguration
@ConditionalOnProperty(prefix = "tsk.payments", name = {"enabled", "stripe.enabled"}, havingValue = "true")
@EnableConfigurationProperties(TskStripeProperties.class)
public class TskStripeAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(TskStripeProvider.class)
    public TskStripeProvider tskStripeProvider(TskStripeProperties props, GatewayClient http,
                                               ObjectProvider<ObjectMapper> mapper, ObjectProvider<Clock> clock) {
        require(props.getApiKey(), "api-key");
        require(props.getWebhookSecret(), "webhook-secret");
        StripeClient client = new StripeClient(http, mapper.getIfAvailable(ObjectMapper::new), props.getApiBaseUrl(),
                props.getApiKey(), props.getApiVersion());
        return new TskStripeProvider(props, client, clock.getIfAvailable(Clock::systemUTC));
    }

    /** Stripe Subscriptions, for plans the gateway renews by itself. Off with {@code tsk.payments.stripe.recurring-enabled=false}. */
    @Bean
    @ConditionalOnMissingBean(StripeRecurringProvider.class)
    @ConditionalOnProperty(prefix = "tsk.payments.stripe", name = "recurring-enabled", havingValue = "true", matchIfMissing = true)
    public StripeRecurringProvider tskStripeRecurringProvider(TskStripeProperties props, GatewayClient http,
                                                              ObjectProvider<ObjectMapper> mapper,
                                                              ObjectProvider<PaymentIdGenerator> ids) {
        require(props.getApiKey(), "api-key");
        require(props.getWebhookSecret(), "webhook-secret");
        return new StripeRecurringProvider(props, new StripeClient(http, mapper.getIfAvailable(ObjectMapper::new), props.getApiBaseUrl(),
                props.getApiKey(), props.getApiVersion()), ids.getIfAvailable(TskPaymentIdGenerator::new));
    }

    private static void require(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("tsk.payments.stripe." + name + " is required when tsk.payments.stripe.enabled=true");
        }
    }
}
