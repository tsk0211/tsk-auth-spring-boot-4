package dev.tsk.payments.razorpay;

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
import java.util.ArrayList;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskRazorpayProviderTest {

    private static final Instant NOW = Instant.parse("2026-12-17T10:00:00Z");
    private static final String WEBHOOK_SECRET = "whsec_test_value";

    private final ObjectMapper json = new ObjectMapper();
    private final List<GatewayRequest> sent = new ArrayList<>();
    private final Deque<GatewayResponse> answers = new ArrayDeque<>();
    private final TskRazorpayProperties props = new TskRazorpayProperties();
    private final TskRazorpayProvider provider;

    TskRazorpayProviderTest() {
        props.setKeyId("rzp_test_abc");
        props.setKeySecret("secret");
        props.setWebhookSecret(WEBHOOK_SECRET);
        RazorpayClient client = new RazorpayClient(r -> { sent.add(r); return answers.pop(); }, json,
                "https://api.razorpay.test/", "rzp_test_abc", "secret");
        provider = new TskRazorpayProvider(props, client, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static ProviderOrderRequest request(PaymentFlow flow, String currency, Instant expiresAt) {
        return new ProviderOrderRequest("pay-1", "user-1", new Money(currency, 50000), "Pro plan", flow,
                Set.of(PaymentMethod.UPI), expiresAt, "https://app.example/done", null);
    }

    @Test
    void qrIsSingleUseFixedAmountAndClosesAtExpiry() throws Exception {
        answers.add(new GatewayResponse(200, "{\"id\":\"qr_1\",\"image_url\":\"https://rzp.io/qr_1.png\",\"close_by\":" + NOW.plusSeconds(600).getEpochSecond() + "}"));
        ProviderOrder order = provider.createOrder(request(PaymentFlow.QR, "INR", NOW.plusSeconds(600)));

        assertThat(order.providerOrderId()).isEqualTo("qr_1");
        assertThat(order.qrImageUrl()).isEqualTo("https://rzp.io/qr_1.png");
        assertThat(order.clientData()).containsOnlyKeys("keyId");
        var body = json.readTree(sent.get(0).body());
        assertThat(sent.get(0).uri().toString()).isEqualTo("https://api.razorpay.test/v1/payments/qr_codes");
        assertThat(body.path("usage").asText()).isEqualTo("single_use");
        assertThat(body.path("fixed_amount").asBoolean()).isTrue();
        assertThat(body.path("payment_amount").asLong()).isEqualTo(50000);
        assertThat(body.path("close_by").asLong()).isEqualTo(NOW.plusSeconds(600).getEpochSecond());
        assertThat(sent.get(0).headers().get("Authorization")).startsWith("Basic ");
    }

    @Test
    void qrIsRupeesOnly() {
        assertThatThrownBy(() -> provider.createOrder(request(PaymentFlow.QR, "USD", NOW.plusSeconds(600))))
                .isInstanceOfSatisfying(PaymentProviderException.class, e -> assertThat(e.orderMayExist()).isFalse());
        assertThat(sent).isEmpty();
    }

    @Test
    void checkoutIsAnExpiringPaymentLinkWithOnlyTheOfferedMethods() throws Exception {
        answers.add(new GatewayResponse(200, "{\"id\":\"plink_1\",\"short_url\":\"https://rzp.io/i/x\"}"));
        ProviderOrder order = provider.createOrder(request(PaymentFlow.CHECKOUT, "INR", NOW.plusSeconds(60)));

        assertThat(order.checkoutUrl()).isEqualTo("https://rzp.io/i/x");
        var body = json.readTree(sent.get(0).body());
        assertThat(body.path("reference_id").asText()).isEqualTo("pay-1");
        assertThat(body.path("accept_partial").asBoolean()).isFalse();
        assertThat(body.path("expire_by").asLong()).isGreaterThanOrEqualTo(NOW.plusSeconds(15 * 60).getEpochSecond());
        assertThat(body.path("options").path("checkout").path("method").path("upi").asText()).isEqualTo("1");
        assertThat(body.path("options").path("checkout").path("method").path("card").asText()).isEqualTo("0");
    }

    @Test
    void serverErrorWhileCreatingLeavesTheOutcomeUnknown() {
        answers.add(new GatewayResponse(502, "{}"));
        assertThatThrownBy(() -> provider.createOrder(request(PaymentFlow.CHECKOUT, "INR", NOW.plusSeconds(3600))))
                .isInstanceOfSatisfying(PaymentProviderException.class, e -> assertThat(e.orderMayExist()).isTrue());
    }

    @Test
    void linkCountsAsPaidOnlyWithACapturedPayment() {
        answers.add(new GatewayResponse(200, "{\"status\":\"paid\",\"currency\":\"INR\",\"payments\":[{\"payment_id\":\"pay_9\",\"amount\":50000,\"status\":\"captured\",\"created_at\":1}]}"));
        ProviderOrderStatus paid = provider.fetchOrder("plink_1", PaymentFlow.CHECKOUT);
        assertThat(paid.paid()).isTrue();
        assertThat(paid.providerPaymentId()).isEqualTo("pay_9");
        assertThat(paid.currency()).isEqualTo("INR");
        assertThat(paid.amountMinor()).isEqualTo(50000);

        answers.add(new GatewayResponse(200, "{\"status\":\"created\",\"payments\":[]}"));
        assertThat(provider.fetchOrder("plink_1", PaymentFlow.CHECKOUT).paid()).isFalse();
    }

    @Test
    void keyModeMustMatch() {
        provider.checkMode(PaymentMode.TEST);
        assertThatThrownBy(() -> provider.checkMode(PaymentMode.LIVE)).isInstanceOf(IllegalStateException.class);
    }

    private static WebhookRequest signed(String body, String secret) {
        return new WebhookRequest(body, Map.of("X-Razorpay-Signature", WebhookSignatures.hmacSha256Hex(secret, body),
                "X-Razorpay-Event-Id", "evt_1"));
    }

    @Test
    void qrCreditedWebhookMapsToSuccess() {
        String body = "{\"event\":\"qr_code.credited\",\"created_at\":1700000000,\"payload\":{\"qr_code\":{\"entity\":{\"id\":\"qr_1\"}},"
                + "\"payment\":{\"entity\":{\"id\":\"pay_9\",\"amount\":50000,\"currency\":\"INR\"}}}}";
        PaymentEvent e = provider.parseWebhook(signed(body, WEBHOOK_SECRET));
        assertThat(e.type()).isEqualTo(PaymentEventType.SUCCEEDED);
        assertThat(e.eventId()).isEqualTo("evt_1");
        assertThat(e.providerOrderId()).isEqualTo("qr_1");
        assertThat(e.providerPaymentId()).isEqualTo("pay_9");
        assertThat(e.amountMinor()).isEqualTo(50000);
        assertThat(e.signedAt()).isNull();
    }

    @Test
    void refundWebhookNamesThePaymentAndWhetherItIsFull() {
        String body = "{\"event\":\"refund.processed\",\"payload\":{\"refund\":{\"entity\":{\"payment_id\":\"pay_9\",\"amount\":50000,\"currency\":\"INR\"}},"
                + "\"payment\":{\"entity\":{\"id\":\"pay_9\",\"amount\":50000,\"amount_refunded\":50000}}}}";
        PaymentEvent e = provider.parseWebhook(signed(body, WEBHOOK_SECRET));
        assertThat(e.type()).isEqualTo(PaymentEventType.REFUNDED);
        assertThat(e.providerOrderId()).isNull();
        assertThat(e.providerPaymentId()).isEqualTo("pay_9");
        assertThat(e.fullRefund()).isTrue();
    }

    @Test
    void failedAttemptsAreNotUsed() {
        PaymentEvent e = provider.parseWebhook(signed("{\"event\":\"payment.failed\"}", WEBHOOK_SECRET));
        assertThat(e.type()).isEqualTo(PaymentEventType.IGNORED);
    }

    @Test
    void unsignedOrForgedWebhooksAreRefusedBeforeReading() {
        String body = "{\"event\":\"qr_code.credited\"}";
        assertThatThrownBy(() -> provider.parseWebhook(new WebhookRequest(body, Map.of()))).isInstanceOf(WebhookSignatureException.class);
        assertThatThrownBy(() -> provider.parseWebhook(signed(body, "other"))).isInstanceOf(WebhookSignatureException.class);
        WebhookRequest tampered = new WebhookRequest(body + " ", signed(body, WEBHOOK_SECRET).headers());
        assertThatThrownBy(() -> provider.parseWebhook(tampered)).isInstanceOf(WebhookSignatureException.class);
    }
}
