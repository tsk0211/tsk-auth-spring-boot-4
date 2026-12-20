package dev.tsk.payments.razorpay;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.payments.model.Money;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.spi.PaymentEvent;
import dev.tsk.payments.spi.PaymentEventType;
import dev.tsk.payments.spi.PaymentProviderException;
import dev.tsk.payments.spi.ProviderOrderRequest;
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
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Razorpay's other answers: errors, closing orders, captured payments, and each webhook type. */
class TskRazorpayGatewayTest {

    private static final Instant NOW = Instant.parse("2026-12-17T10:00:00Z");
    private static final String SECRET = "whsec_r";

    private final List<GatewayRequest> sent = new ArrayList<>();
    private final Deque<GatewayResponse> answers = new ArrayDeque<>();
    private final TskRazorpayProperties props = new TskRazorpayProperties();
    private final TskRazorpayProvider provider;

    TskRazorpayGatewayTest() {
        props.setKeyId("rzp_test_abc");
        props.setKeySecret("secret");
        props.setWebhookSecret(SECRET);
        RazorpayClient client = new RazorpayClient(r -> { sent.add(r); return answers.pop(); }, new ObjectMapper(),
                "https://api.razorpay.test", "rzp_test_abc", "secret");
        provider = new TskRazorpayProvider(props, client, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static ProviderOrderRequest link(String successUrl) {
        return new ProviderOrderRequest("pay-1", "user-1", new Money("INR", 50000), null, PaymentFlow.CHECKOUT,
                Set.of(PaymentMethod.CARD), null, successUrl, null);
    }

    private static WebhookRequest signed(String body, String eventId) {
        return new WebhookRequest(body, Map.of("X-Razorpay-Signature", WebhookSignatures.hmacSha256Hex(SECRET, body),
                "X-Razorpay-Event-Id", eventId));
    }

    @Test
    void whatTheProviderOffersFollowsItsSettings() {
        props.setMethods(EnumSet.of(PaymentMethod.UPI, PaymentMethod.CARD));
        assertThat(provider.supportedMethods()).containsExactlyInAnyOrder(PaymentMethod.UPI, PaymentMethod.CARD);
        assertThat(provider.supports(PaymentFlow.QR)).isTrue();
        props.setQrEnabled(false);
        assertThat(provider.supports(PaymentFlow.QR)).isFalse();
        props.setCurrencies(Set.of("inr"));
        assertThat(provider.currencies()).containsExactly("INR");
    }

    @Test
    void aLinkWithoutACallbackKeepsTheMinimumLifetime() throws Exception {
        answers.add(new GatewayResponse(200, "{\"id\":\"plink_1\",\"short_url\":\"https://rzp.io/x\",\"expire_by\":0}"));
        var order = provider.createOrder(link(null));
        assertThat(sent.get(0).body()).doesNotContain("callback_url");
        assertThat(sent.get(0).headers().get("Authorization")).startsWith("Basic ");
        assertThat(order.expiresAt()).isAfter(NOW);
        assertThat(order.clientData()).containsEntry("keyId", "rzp_test_abc");
    }

    @Test
    void gatewayErrorsNameTheirCodeAndOnlyServerErrorsMayHaveCreatedTheOrder() {
        answers.add(new GatewayResponse(400, "{\"error\":{\"code\":\"BAD_REQUEST_ERROR\"}}"));
        assertThatThrownBy(() -> provider.createOrder(link("https://app/ok"))).hasMessage("razorpay_400_BAD_REQUEST_ERROR")
                .satisfies(e -> assertThat(((PaymentProviderException) e).orderMayExist()).isFalse());
        answers.add(new GatewayResponse(502, "<html>"));
        assertThatThrownBy(() -> provider.createOrder(link("https://app/ok"))).hasMessage("razorpay_502")
                .satisfies(e -> assertThat(((PaymentProviderException) e).orderMayExist()).isTrue());
        answers.add(new GatewayResponse(404, null));
        assertThatThrownBy(() -> provider.fetchOrder("plink_1", PaymentFlow.CHECKOUT)).hasMessage("razorpay_404");
        answers.add(new GatewayResponse(200, "{bad"));
        assertThatThrownBy(() -> provider.fetchOrder("plink_1", PaymentFlow.CHECKOUT)).hasMessage("razorpay_unreadable_response");
    }

    @Test
    void closingIgnoresARefusalButNotAServerError() {
        answers.add(new GatewayResponse(400, "{}"));
        provider.cancelOrder("plink_1", PaymentFlow.CHECKOUT);
        answers.add(new GatewayResponse(400, "{}"));
        provider.cancelOrder("qr_1", PaymentFlow.QR);
        assertThat(sent).extracting(r -> r.uri().getPath())
                .containsExactly("/v1/payment_links/plink_1/cancel", "/v1/payments/qr_codes/qr_1/close");
        answers.add(new GatewayResponse(503, ""));
        assertThatThrownBy(() -> provider.cancelOrder("qr_1", PaymentFlow.QR)).hasMessage("razorpay_503_on_close");
    }

    @Test
    void onlyACapturedPaymentCountsAsPaid() {
        answers.add(new GatewayResponse(200, "{\"status\":\"created\"}"));
        assertThat(provider.fetchOrder("plink_1", PaymentFlow.CHECKOUT).paid()).isFalse();
        answers.add(new GatewayResponse(200, "{\"status\":\"paid\",\"payments\":[{\"status\":\"failed\",\"payment_id\":\"p0\"}]}"));
        assertThat(provider.fetchOrder("plink_1", PaymentFlow.CHECKOUT).paid()).isFalse();
        answers.add(new GatewayResponse(200, "{\"status\":\"paid\",\"currency\":\"INR\",\"payments\":"
                + "[{\"status\":\"captured\",\"payment_id\":\"pay_9\",\"amount\":50000}]}"));
        var paid = provider.fetchOrder("plink_1", PaymentFlow.CHECKOUT);
        assertThat(paid.providerPaymentId()).isEqualTo("pay_9");
        assertThat(paid.paidAt()).as("no time given").isEqualTo(NOW);

        answers.add(new GatewayResponse(200, "{\"items\":{}}"));
        assertThat(provider.fetchOrder("qr_1", PaymentFlow.QR).paid()).isFalse();
        answers.add(new GatewayResponse(200, "{\"items\":[{\"status\":\"captured\",\"id\":\"pay_q\",\"currency\":\"inr\","
                + "\"amount\":50000,\"created_at\":1700000000}]}"));
        assertThat(provider.fetchOrder("qr_1", PaymentFlow.QR).currency()).isEqualTo("INR");
    }

    @Test
    void eachWebhookTypeMapsToItsEvent() {
        String qr = "{\"event\":\"qr_code.credited\",\"created_at\":1700000000,\"payload\":{\"qr_code\":{\"entity\":{\"id\":\"qr_1\"}},"
                + "\"payment\":{\"entity\":{\"id\":\"pay_1\",\"currency\":\"inr\",\"amount\":500}}}}";
        PaymentEvent credited = provider.parseWebhook(signed(qr, "ev1"));
        assertThat(credited.type()).isEqualTo(PaymentEventType.SUCCEEDED);
        assertThat(credited.providerOrderId()).isEqualTo("qr_1");
        assertThat(credited.eventId()).isEqualTo("ev1");

        assertThat(type("{\"event\":\"payment_link.cancelled\",\"payload\":{\"payment_link\":{\"entity\":{\"id\":\"pl\"}}}}"))
                .isEqualTo(PaymentEventType.EXPIRED);
        assertThat(type("{\"event\":\"qr_code.closed\",\"payload\":{\"qr_code\":{\"entity\":{\"id\":\"qr\"}}}}"))
                .isEqualTo(PaymentEventType.EXPIRED);
        assertThat(type("{\"event\":\"order.paid\"}")).isEqualTo(PaymentEventType.IGNORED);

        PaymentEvent partial = provider.parseWebhook(signed("{\"event\":\"refund.processed\",\"payload\":{"
                + "\"refund\":{\"entity\":{\"payment_id\":\"pay_1\",\"currency\":\"inr\",\"amount\":100}},"
                + "\"payment\":{\"entity\":{\"amount\":500,\"amount_refunded\":100}}}}", "ev2"));
        assertThat(partial.type()).isEqualTo(PaymentEventType.REFUNDED);
        assertThat(partial.fullRefund()).isFalse();

        PaymentEvent dispute = provider.parseWebhook(signed("{\"event\":\"payment.dispute.created\",\"payload\":{"
                + "\"dispute\":{\"entity\":{\"payment_id\":\"pay_1\",\"currency\":\"inr\",\"amount\":500}}}}", "ev3"));
        assertThat(dispute.type()).isEqualTo(PaymentEventType.DISPUTED);
        assertThat(dispute.providerPaymentId()).isEqualTo("pay_1");
    }

    private PaymentEventType type(String body) {
        return provider.parseWebhook(signed(body, "ev")).type();
    }

    @Test
    void aMissingSignatureIsRefused() {
        assertThatThrownBy(() -> provider.parseWebhook(new WebhookRequest("{}", Map.of())))
                .isInstanceOf(WebhookSignatureException.class).hasMessage("missing_signature");
        assertThatThrownBy(() -> provider.parseWebhook(new WebhookRequest("{}", Map.of("X-Razorpay-Signature", " "))))
                .hasMessage("missing_signature");
    }

    @Test
    void aBodyThatCannotBeWrittenIsAClearRefusal() {
        RazorpayClient client = new RazorpayClient(r -> new GatewayResponse(200, "{}"), new ObjectMapper(),
                "https://x", "k", "s");
        assertThatThrownBy(() -> client.post("/v1/x", new Object()))
                .isInstanceOf(PaymentProviderException.class).hasMessage("razorpay_request_not_serializable");
        assertThat(client.postRaw("/v1/x", null).ok()).isTrue();
    }
}
