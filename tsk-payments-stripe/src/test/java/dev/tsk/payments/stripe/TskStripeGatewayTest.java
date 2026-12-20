package dev.tsk.payments.stripe;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.payments.model.Money;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.spi.PaymentEvent;
import dev.tsk.payments.spi.PaymentEventType;
import dev.tsk.payments.spi.PaymentProviderException;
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
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Stripe's other answers: errors, other session states, and the webhook types besides a plain success. */
class TskStripeGatewayTest {

    private static final Instant NOW = Instant.parse("2026-12-17T10:00:00Z");
    private static final String SECRET = "whsec_x";

    private final List<GatewayRequest> sent = new ArrayList<>();
    private final Deque<GatewayResponse> answers = new ArrayDeque<>();
    private final TskStripeProperties props = new TskStripeProperties();
    private final TskStripeProvider provider;

    TskStripeGatewayTest() {
        props.setApiKey("sk_test_abc");
        props.setWebhookSecret(SECRET);
        StripeClient client = new StripeClient(r -> { sent.add(r); return answers.pop(); }, new ObjectMapper(),
                "https://api.stripe.test/", "sk_test_abc", "2025-01-01");
        provider = new TskStripeProvider(props, client, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static ProviderOrderRequest request(Instant expiresAt, String description, String failureUrl) {
        return new ProviderOrderRequest("pay-1", "user-1", new Money("EUR", 999), description, PaymentFlow.CHECKOUT,
                Set.of(PaymentMethod.CARD), expiresAt, "https://app/ok", failureUrl);
    }

    private static WebhookRequest signed(String body) {
        long t = NOW.getEpochSecond();
        return new WebhookRequest(body, Map.of("Stripe-Signature",
                "t=" + t + ", v1=bad, junk, v1=" + WebhookSignatures.hmacSha256Hex(SECRET, t + "." + body)));
    }

    @Test
    void whatTheProviderOffersFollowsItsSettings() {
        assertThat(provider.supportedMethods()).containsExactly(PaymentMethod.CARD);
        props.setMethods(EnumSet.noneOf(PaymentMethod.class));
        assertThat(provider.supportedMethods()).isEmpty();
        assertThat(provider.supports(PaymentFlow.QR)).isTrue();
        props.setQrEnabled(false);
        assertThat(provider.supports(PaymentFlow.QR)).isFalse();
        assertThat(provider.supports(PaymentFlow.CHECKOUT)).isTrue();
        props.setCurrencies(Set.of("usd", "Eur"));
        assertThat(provider.currencies()).containsExactlyInAnyOrder("USD", "EUR");
    }

    @Test
    void aSessionCarriesTheChosenMethodsVersionAndAClampedExpiry() {
        props.setPaymentMethodTypes(List.of("card", "link"));
        answers.add(new GatewayResponse(200, "{\"id\":\"cs_9\",\"url\":\"https://c/cs_9\"}"));
        var order = provider.createOrder(request(NOW.plusSeconds(48 * 3600), " ", "https://app/cancel"));

        GatewayRequest r = sent.get(0);
        assertThat(r.uri().toString()).isEqualTo("https://api.stripe.test/v1/checkout/sessions");
        assertThat(r.headers()).containsEntry("Stripe-Version", "2025-01-01");
        assertThat(r.body()).contains("payment_method_types%5B0%5D=card").contains("payment_method_types%5B1%5D=link")
                .contains("name%5D=Payment").contains("cancel_url=https%3A%2F%2Fapp%2Fcancel");
        assertThat(order.expiresAt()).as("Stripe allows at most 24 hours").isBefore(NOW.plusSeconds(25 * 3600));
    }

    @Test
    void gatewayErrorsNameTheirCodeAndOnlyServerErrorsMayHaveCreatedTheOrder() {
        answers.add(new GatewayResponse(402, "{\"error\":{\"code\":\"card_declined\"}}"));
        assertThatThrownBy(() -> provider.createOrder(request(null, "Pro", null)))
                .isInstanceOf(PaymentProviderException.class).hasMessage("stripe_402_card_declined")
                .satisfies(e -> assertThat(((PaymentProviderException) e).orderMayExist()).isFalse());
        answers.add(new GatewayResponse(500, "{\"error\":{\"type\":\"api_error\"}}"));
        assertThatThrownBy(() -> provider.createOrder(request(null, "Pro", null))).hasMessage("stripe_500_api_error")
                .satisfies(e -> assertThat(((PaymentProviderException) e).orderMayExist()).isTrue());
        answers.add(new GatewayResponse(503, "<html>"));
        assertThatThrownBy(() -> provider.fetchOrder("cs_1", PaymentFlow.CHECKOUT)).hasMessage("stripe_503");
        answers.add(new GatewayResponse(404, null));
        assertThatThrownBy(() -> provider.fetchOrder("cs_1", PaymentFlow.CHECKOUT)).hasMessage("stripe_404");
        answers.add(new GatewayResponse(200, "not json"));
        assertThatThrownBy(() -> provider.fetchOrder("cs_1", PaymentFlow.CHECKOUT)).hasMessage("stripe_unreadable_response");
    }

    @Test
    void expiringASessionIgnoresARefusalButNotAServerError() {
        answers.add(new GatewayResponse(400, "{}"));
        provider.cancelOrder("cs_1", PaymentFlow.CHECKOUT);
        assertThat(sent.get(0).uri().getPath()).isEqualTo("/v1/checkout/sessions/cs_1/expire");
        answers.add(new GatewayResponse(502, ""));
        assertThatThrownBy(() -> provider.cancelOrder("cs_1", PaymentFlow.CHECKOUT)).hasMessage("stripe_502_on_expire");
    }

    @Test
    void aPaidSessionReadsAnExpandedIntentAndAnUnpaidOneIsNotPaid() {
        answers.add(new GatewayResponse(200, "{\"payment_status\":\"unpaid\"}"));
        assertThat(provider.fetchOrder("cs_1", PaymentFlow.CHECKOUT).paid()).isFalse();

        answers.add(new GatewayResponse(200, "{\"payment_status\":\"paid\",\"currency\":\"eur\",\"amount_total\":999,"
                + "\"payment_intent\":{\"id\":\"pi_1\",\"created\":1700000000}}"));
        ProviderOrderStatus s = provider.fetchOrder("cs_1", PaymentFlow.CHECKOUT);
        assertThat(s.providerPaymentId()).isEqualTo("pi_1");
        assertThat(s.currency()).isEqualTo("EUR");
        assertThat(s.paidAt()).isEqualTo(Instant.ofEpochSecond(1700000000));

        answers.add(new GatewayResponse(200, "{\"payment_status\":\"paid\",\"payment_intent\":\"pi_2\"}"));
        assertThat(provider.fetchOrder("cs_1", PaymentFlow.CHECKOUT).paidAt()).as("no time given").isEqualTo(NOW);
    }

    @Test
    void eachWebhookTypeMapsToItsEvent() {
        String session = "{\"id\":\"cs_1\",\"payment_intent\":\"pi_1\",\"currency\":\"eur\",\"amount_total\":999}";
        assertThat(type("checkout.session.async_payment_succeeded", session)).isEqualTo(PaymentEventType.SUCCEEDED);
        assertThat(type("checkout.session.async_payment_failed", session)).isEqualTo(PaymentEventType.FAILED);
        assertThat(type("checkout.session.expired", session)).isEqualTo(PaymentEventType.EXPIRED);
        assertThat(type("customer.created", "{}")).isEqualTo(PaymentEventType.IGNORED);

        PaymentEvent dispute = provider.parseWebhook(signed("{\"id\":\"evt_d\",\"type\":\"charge.dispute.created\","
                + "\"data\":{\"object\":{\"payment_intent\":\"pi_1\",\"currency\":\"eur\",\"amount\":999}}}"));
        assertThat(dispute.type()).isEqualTo(PaymentEventType.DISPUTED);
        assertThat(dispute.amountMinor()).isEqualTo(999);
        assertThat(dispute.providerOrderId()).isNull();
    }

    private PaymentEventType type(String type, String object) {
        return provider.parseWebhook(signed("{\"id\":\"evt\",\"type\":\"" + type + "\",\"data\":{\"object\":" + object + "}}")).type();
    }

    @Test
    void aSignatureWithAnUnreadableTimeIsRefused() {
        String body = "{}";
        assertThatThrownBy(() -> provider.parseWebhook(new WebhookRequest(body, Map.of("Stripe-Signature", "t=soon,v1=ab"))))
                .isInstanceOf(WebhookSignatureException.class).hasMessage("malformed_signature");
        assertThatThrownBy(() -> provider.parseWebhook(new WebhookRequest(body, Map.of("Stripe-Signature", "t=1"))))
                .hasMessage("malformed_signature");
        assertThatThrownBy(() -> provider.parseWebhook(new WebhookRequest(body, Map.of("Stripe-Signature", " "))))
                .hasMessage("missing_signature");
    }
}
