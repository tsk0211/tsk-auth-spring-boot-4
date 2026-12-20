package dev.tsk.payments.autoconfigure;

import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.model.PaymentMode;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Every tsk.payments.* setting binds under the name the docs give it. */
class TskPaymentsPropertiesTest {

    private static TskPaymentsProperties bind(Map<String, String> values) {
        return new Binder(new MapConfigurationPropertySource(values))
                .bindOrCreate("tsk.payments", TskPaymentsProperties.class);
    }

    @Test
    void theDefaultsAreSafeForTesting() {
        TskPaymentsProperties p = bind(Map.of());
        assertThat(p.isEnabled()).isFalse();
        assertThat(p.getMode()).isEqualTo(PaymentMode.TEST);
        assertThat(p.getDefaultCurrency()).isEqualTo("INR");
        assertThat(p.getMethods()).containsExactlyInAnyOrder(PaymentMethod.values());
        assertThat(p.getStore()).isEqualTo("auto");
        assertThat(p.getBasePath()).isEqualTo("/tsk/payments");
        assertThat(p.isRuntimeToggle()).isTrue();
        assertThat(p.getCheckout().getExpiry()).isEqualTo(Duration.ofMinutes(30));
        assertThat(p.getCheckout().getMaxOpenPerBuyer()).isEqualTo(5);
        assertThat(p.getQr().isEnabled()).isTrue();
        assertThat(p.getWebhook().getMaxBodySize()).isEqualTo(65_536);
        assertThat(p.getWebhook().isGatewayRecheck()).isTrue();
        assertThat(p.getExpiryJob().isEnabled()).isTrue();
        assertThat(p.getAdmin().isEnabled()).isFalse();
        assertThat(p.getAdmin().getAuthorities()).isEmpty();
        assertThat(p.getRouting()).isEmpty();
    }

    @Test
    void everySettingBinds() {
        TskPaymentsProperties p = bind(Map.ofEntries(
                Map.entry("tsk.payments.enabled", "true"),
                Map.entry("tsk.payments.mode", "LIVE"),
                Map.entry("tsk.payments.default-provider", "razorpay"),
                Map.entry("tsk.payments.failover", "true"),
                Map.entry("tsk.payments.default-currency", "USD"),
                Map.entry("tsk.payments.methods", "CARD,UPI"),
                Map.entry("tsk.payments.store", "memory"),
                Map.entry("tsk.payments.base-path", "/pay"),
                Map.entry("tsk.payments.runtime-toggle", "false"),
                Map.entry("tsk.payments.routing[0].currency", "USD"),
                Map.entry("tsk.payments.routing[0].method", "CARD"),
                Map.entry("tsk.payments.routing[0].flow", "QR"),
                Map.entry("tsk.payments.routing[0].provider", "stripe"),
                Map.entry("tsk.payments.checkout.expiry", "45m"),
                Map.entry("tsk.payments.checkout.success-url", "https://app/ok"),
                Map.entry("tsk.payments.checkout.failure-url", "https://app/fail"),
                Map.entry("tsk.payments.checkout.max-open-per-buyer", "2"),
                Map.entry("tsk.payments.qr.enabled", "false"),
                Map.entry("tsk.payments.qr.expiry", "5m"),
                Map.entry("tsk.payments.gateway.connect-timeout", "2s"),
                Map.entry("tsk.payments.gateway.read-timeout", "9s"),
                Map.entry("tsk.payments.webhook.path", "/hooks"),
                Map.entry("tsk.payments.webhook.tolerance", "1m"),
                Map.entry("tsk.payments.webhook.max-body-size", "2048"),
                Map.entry("tsk.payments.webhook.processing-timeout", "3m"),
                Map.entry("tsk.payments.webhook.gateway-recheck", "false"),
                Map.entry("tsk.payments.expiry-job.enabled", "false"),
                Map.entry("tsk.payments.expiry-job.interval", "30s"),
                Map.entry("tsk.payments.expiry-job.batch-size", "7"),
                Map.entry("tsk.payments.refunds.revoke-on-partial", "true"),
                Map.entry("tsk.payments.refunds.revoke-on-dispute", "false"),
                Map.entry("tsk.payments.admin.enabled", "true"),
                Map.entry("tsk.payments.admin.authorities", "ROLE_ADMIN,plan:write")));

        assertThat(p.isEnabled()).isTrue();
        assertThat(p.getMode()).isEqualTo(PaymentMode.LIVE);
        assertThat(p.getDefaultProvider()).isEqualTo("razorpay");
        assertThat(p.isFailover()).isTrue();
        assertThat(p.getDefaultCurrency()).isEqualTo("USD");
        assertThat(p.getMethods()).containsExactlyInAnyOrder(PaymentMethod.CARD, PaymentMethod.UPI);
        assertThat(p.getStore()).isEqualTo("memory");
        assertThat(p.getBasePath()).isEqualTo("/pay");
        assertThat(p.isRuntimeToggle()).isFalse();
        TskPaymentsProperties.Route route = p.getRouting().get(0);
        assertThat(route.getCurrency()).isEqualTo("USD");
        assertThat(route.getMethod()).isEqualTo(PaymentMethod.CARD);
        assertThat(route.getFlow()).isEqualTo(PaymentFlow.QR);
        assertThat(route.getProvider()).isEqualTo("stripe");
        assertThat(p.getCheckout().getExpiry()).isEqualTo(Duration.ofMinutes(45));
        assertThat(p.getCheckout().getSuccessUrl()).isEqualTo("https://app/ok");
        assertThat(p.getCheckout().getFailureUrl()).isEqualTo("https://app/fail");
        assertThat(p.getCheckout().getMaxOpenPerBuyer()).isEqualTo(2);
        assertThat(p.getQr().isEnabled()).isFalse();
        assertThat(p.getQr().getExpiry()).isEqualTo(Duration.ofMinutes(5));
        assertThat(p.getGateway().getConnectTimeout()).isEqualTo(Duration.ofSeconds(2));
        assertThat(p.getGateway().getReadTimeout()).isEqualTo(Duration.ofSeconds(9));
        assertThat(p.getWebhook().getPath()).isEqualTo("/hooks");
        assertThat(p.getWebhook().getTolerance()).isEqualTo(Duration.ofMinutes(1));
        assertThat(p.getWebhook().getMaxBodySize()).isEqualTo(2048);
        assertThat(p.getWebhook().getProcessingTimeout()).isEqualTo(Duration.ofMinutes(3));
        assertThat(p.getWebhook().isGatewayRecheck()).isFalse();
        assertThat(p.getExpiryJob().isEnabled()).isFalse();
        assertThat(p.getExpiryJob().getInterval()).isEqualTo(Duration.ofSeconds(30));
        assertThat(p.getExpiryJob().getBatchSize()).isEqualTo(7);
        assertThat(p.getRefunds().isRevokeOnPartial()).isTrue();
        assertThat(p.getRefunds().isRevokeOnDispute()).isFalse();
        assertThat(p.getAdmin().isEnabled()).isTrue();
        assertThat(p.getAdmin().getAuthorities()).containsExactly("ROLE_ADMIN", "plan:write");
    }

    @Test
    void anEmptyListIsKeptAsAnEmptyList() {
        TskPaymentsProperties p = new TskPaymentsProperties();
        p.setRouting(null);
        p.getAdmin().setAuthorities(null);
        assertThat(p.getRouting()).isEmpty();
        assertThat(p.getAdmin().getAuthorities()).isEmpty();
    }
}
