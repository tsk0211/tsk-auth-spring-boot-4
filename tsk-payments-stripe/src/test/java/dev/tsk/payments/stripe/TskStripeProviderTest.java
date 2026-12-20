package dev.tsk.payments.stripe;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.payments.model.Money;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.model.PaymentMode;
import dev.tsk.payments.spi.PaymentEvent;
import dev.tsk.payments.spi.PaymentEventType;
import dev.tsk.payments.spi.PaymentProviderException;
import dev.tsk.payments.spi.ProviderOrder;
import dev.tsk.payments.spi.ProviderOrderRequest;
import dev.tsk.payments.spi.ProviderOrderStatus;
import dev.tsk.payments.spi.WebhookRequest;
import dev.tsk.payments.spi.WebhookSignatureException;
import dev.tsk.payments.spi.http.GatewayRequest;
import dev.tsk.payments.spi.http.GatewayResponse;
import dev.tsk.payments.spi.http.WebhookSignatures;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskStripeProviderTest {

    private static final Instant NOW = Instant.parse("2026-12-17T10:00:00Z");
    private static final String WEBHOOK_SECRET = "whsec_test_value";

    private final List<GatewayRequest> sent = new ArrayList<>();
    private final Deque<GatewayResponse> answers = new ArrayDeque<>();
    private final TskStripeProperties props = new TskStripeProperties();
    private final TskStripeProvider provider;

    TskStripeProviderTest() {
        props.setApiKey("sk_test_abc");
        props.setWebhookSecret(WEBHOOK_SECRET);
        StripeClient client = new StripeClient(r -> { sent.add(r); return answers.pop(); }, new ObjectMapper(),
                "https://api.stripe.test", "sk_test_abc", null);
        provider = new TskStripeProvider(props, client, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static ProviderOrderRequest request(String successUrl) {
        return new ProviderOrderRequest("pay-1", "user-1", new Money("USD", 500), "Pro plan", PaymentFlow.CHECKOUT,
                Set.of(PaymentMethod.CARD), NOW.plusSeconds(600), successUrl, null);
    }

    @Test
    void checkoutSessionIsIdempotentFixedAmountAndExpires() {
        answers.add(new GatewayResponse(200, "{\"id\":\"cs_1\",\"url\":\"https://checkout.stripe.test/cs_1\",\"expires_at\":"
                + NOW.plusSeconds(31 * 60).getEpochSecond() + "}"));
        ProviderOrder order = provider.createOrder(request("https://app.example/done"));

        assertThat(order.providerOrderId()).isEqualTo("cs_1");
        assertThat(order.clientData()).isEmpty();
        GatewayRequest r = sent.get(0);
        assertThat(r.headers()).containsEntry("Idempotency-Key", "tsk-pay-1");
        assertThat(r.headers().get("Authorization")).isEqualTo("Bearer sk_test_abc");
        assertThat(r.body()).contains("unit_amount%5D=500").contains("currency%5D=usd").contains("client_reference_id=pay-1");
        // Stripe needs at least 30 minutes, so a 10 minute ask is raised to 31
        assertThat(r.body()).contains("expires_at=" + NOW.plusSeconds(31 * 60).getEpochSecond());
    }

    @Test
    void successUrlIsRequired() {
        assertThatThrownBy(() -> provider.createOrder(request(null))).isInstanceOf(PaymentProviderException.class)
                .hasMessage("stripe_success_url_required");
        assertThat(sent).isEmpty();
    }

    @Test
    void fetchReadsTheIntentFromTheSession() {
        answers.add(new GatewayResponse(200, "{\"payment_status\":\"paid\",\"currency\":\"usd\",\"amount_total\":500,"
                + "\"payment_intent\":{\"id\":\"pi_1\",\"created\":1700000000}}"));
        ProviderOrderStatus s = provider.fetchOrder("cs_1", PaymentFlow.CHECKOUT);
        assertThat(s.paid()).isTrue();
        assertThat(s.providerPaymentId()).isEqualTo("pi_1");
        assertThat(s.currency()).isEqualTo("USD");
        assertThat(s.amountMinor()).isEqualTo(500);
        assertThat(sent.get(0).uri().toString()).endsWith("/v1/checkout/sessions/cs_1?expand%5B%5D=payment_intent");
    }

    @Test
    void keyModeMustMatch() {
        provider.checkMode(PaymentMode.TEST);
        assertThatThrownBy(() -> provider.checkMode(PaymentMode.LIVE)).isInstanceOf(IllegalStateException.class);
    }

    private static WebhookRequest signed(String body, String secret, long t) {
        String sig = WebhookSignatures.hmacSha256Hex(secret, t + "." + body);
        return new WebhookRequest(body, Map.of("Stripe-Signature", "t=" + t + ",v1=" + sig));
    }

    @Test
    void completedPaidSessionIsSuccessWithTheSignedTime() {
        String body = "{\"id\":\"evt_1\",\"type\":\"checkout.session.completed\",\"created\":1700000000,\"data\":{\"object\":"
                + "{\"id\":\"cs_1\",\"payment_status\":\"paid\",\"payment_intent\":\"pi_1\",\"currency\":\"usd\",\"amount_total\":500}}}";
        PaymentEvent e = provider.parseWebhook(signed(body, WEBHOOK_SECRET, NOW.getEpochSecond()));
        assertThat(e.type()).isEqualTo(PaymentEventType.SUCCEEDED);
        assertThat(e.eventId()).isEqualTo("evt_1");
        assertThat(e.providerOrderId()).isEqualTo("cs_1");
        assertThat(e.providerPaymentId()).isEqualTo("pi_1");
        assertThat(e.currency()).isEqualTo("USD");
        assertThat(e.signedAt()).isEqualTo(NOW);
    }

    @Test
    void completedButUnpaidSessionIsNotSuccess() {
        String body = "{\"id\":\"evt_1\",\"type\":\"checkout.session.completed\",\"data\":{\"object\":{\"id\":\"cs_1\",\"payment_status\":\"unpaid\"}}}";
        assertThat(provider.parseWebhook(signed(body, WEBHOOK_SECRET, NOW.getEpochSecond())).type()).isEqualTo(PaymentEventType.IGNORED);
    }

    @Test
    void chargeRefundedNamesTheIntent() {
        String body = "{\"id\":\"evt_2\",\"type\":\"charge.refunded\",\"data\":{\"object\":{\"payment_intent\":\"pi_1\",\"currency\":\"usd\","
                + "\"amount_refunded\":500,\"refunded\":true}}}";
        PaymentEvent e = provider.parseWebhook(signed(body, WEBHOOK_SECRET, NOW.getEpochSecond()));
        assertThat(e.type()).isEqualTo(PaymentEventType.REFUNDED);
        assertThat(e.providerPaymentId()).isEqualTo("pi_1");
        assertThat(e.fullRefund()).isTrue();
    }

    @Test
    void forgedOrMalformedSignaturesAreRefused() {
        String body = "{\"id\":\"evt_1\"}";
        assertThatThrownBy(() -> provider.parseWebhook(signed(body, "other", NOW.getEpochSecond())))
                .isInstanceOf(WebhookSignatureException.class);
        assertThatThrownBy(() -> provider.parseWebhook(new WebhookRequest(body, Map.of("Stripe-Signature", "v1=abc"))))
                .isInstanceOf(WebhookSignatureException.class);
        assertThatThrownBy(() -> provider.parseWebhook(new WebhookRequest(body, Map.of())))
                .isInstanceOf(WebhookSignatureException.class);
    }
}
