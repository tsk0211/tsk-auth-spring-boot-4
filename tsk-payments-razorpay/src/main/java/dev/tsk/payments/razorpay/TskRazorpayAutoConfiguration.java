package dev.tsk.payments.razorpay;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.payments.spi.http.GatewayClient;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

import java.time.Clock;

/**
 * Registers the Razorpay provider when both {@code tsk.payments.enabled} and {@code tsk.payments.razorpay.enabled} are
 * true. Startup fails with a clear message when a key or the webhook secret is missing. Replace the bean to change it.
 */
@AutoConfiguration
@ConditionalOnProperty(prefix = "tsk.payments", name = {"enabled", "razorpay.enabled"}, havingValue = "true")
@EnableConfigurationProperties(TskRazorpayProperties.class)
public class TskRazorpayAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(TskRazorpayProvider.class)
    public TskRazorpayProvider tskRazorpayProvider(TskRazorpayProperties props, GatewayClient http,
                                                   ObjectProvider<ObjectMapper> mapper, ObjectProvider<Clock> clock) {
        require(props.getKeyId(), "key-id");
        require(props.getKeySecret(), "key-secret");
        require(props.getWebhookSecret(), "webhook-secret");
        RazorpayClient client = new RazorpayClient(http, mapper.getIfAvailable(ObjectMapper::new), props.getApiBaseUrl(),
                props.getKeyId(), props.getKeySecret());
        return new TskRazorpayProvider(props, client, clock.getIfAvailable(Clock::systemUTC));
    }

    /** Razorpay Subscriptions, for plans the gateway renews by itself. Off with {@code tsk.payments.razorpay.recurring-enabled=false}. */
    @Bean
    @ConditionalOnMissingBean(RazorpayRecurringProvider.class)
    @ConditionalOnProperty(prefix = "tsk.payments.razorpay", name = "recurring-enabled", havingValue = "true", matchIfMissing = true)
    public RazorpayRecurringProvider tskRazorpayRecurringProvider(TskRazorpayProperties props, GatewayClient http,
                                                                  ObjectProvider<ObjectMapper> mapper) {
        require(props.getKeyId(), "key-id");
        require(props.getKeySecret(), "key-secret");
        require(props.getWebhookSecret(), "webhook-secret");
        return new RazorpayRecurringProvider(props, new RazorpayClient(http, mapper.getIfAvailable(ObjectMapper::new),
                props.getApiBaseUrl(), props.getKeyId(), props.getKeySecret()));
    }

    private static void require(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("tsk.payments.razorpay." + name + " is required when tsk.payments.razorpay.enabled=true");
        }
    }
}
