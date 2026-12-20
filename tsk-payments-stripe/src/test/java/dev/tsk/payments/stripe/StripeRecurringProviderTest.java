package dev.tsk.payments.stripe;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.payments.recurring.RecurringCheckout;
import dev.tsk.payments.recurring.RecurringEvent;
import dev.tsk.payments.recurring.RecurringPlan;
import dev.tsk.payments.recurring.RecurringStart;
import dev.tsk.payments.recurring.RecurringState;
import dev.tsk.payments.spi.PaymentProviderException;
import dev.tsk.payments.spi.WebhookRequest;
import dev.tsk.payments.spi.WebhookSignatureException;
import dev.tsk.payments.spi.http.GatewayRequest;
import dev.tsk.payments.spi.http.GatewayResponse;
import dev.tsk.payments.spi.http.WebhookSignatures;
import org.junit.jupiter.api.Test;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class StripeRecurringProviderTest {

    private static final String SECRET = "whsec_test_value";
    private static final long T = 1_797_000_000L;

    private final List<GatewayRequest> sent = new ArrayList<>();
    private final Deque<GatewayResponse> answers = new ArrayDeque<>();
    private final TskStripeProperties props = new TskStripeProperties();
    private final StripeRecurringProvider provider;

    StripeRecurringProviderTest() {
        props.setWebhookSecret(SECRET);
        props.setSuccessUrl("https://app/ok");
        props.setCancelUrl("https://app/no");
        provider = new StripeRecurringProvider(props, new StripeClient(r -> { sent.add(r); return answers.pop(); }, new ObjectMapper(),
                "https://api.stripe.test/", "sk_test_abc", "2026-01-01"), new dev.tsk.payments.service.TskPaymentIdGenerator());
    }

    private String body(int i) {
        return URLDecoder.decode(sent.get(i).body(), StandardCharsets.UTF_8);
    }

    @Test
    void aPlanPriceBecomesARecurringStripePriceCreatedOnce() {
        answers.add(new GatewayResponse(200, "{\"id\":\"price_1\"}"));

        assertThat(provider.createPlan(new RecurringPlan("pro", 2, "Pro", "INR", 49_900, "MONTH", 3))).isEqualTo("price_1");

        assertThat(sent.get(0).uri().toString()).isEqualTo("https://api.stripe.test/v1/prices");
        assertThat(sent.get(0).headers()).containsEntry("Idempotency-Key", "tsk-price-pro-v2-INR-MONTH-3")
                .containsEntry("Stripe-Version", "2026-01-01");
        assertThat(body(0)).contains("currency=inr", "unit_amount=49900", "recurring[interval]=month", "recurring[interval_count]=3",
                "product_data[name]=Pro", "metadata[tsk_plan]=pro", "metadata[tsk_plan_version]=2");
        assertThat(provider.id()).isEqualTo("stripe");
    }

    @Test
    void aPriceWithoutAnIdOrANameIsHandled() {
        answers.add(new GatewayResponse(200, "{}"));
        assertThatThrownBy(() -> provider.createPlan(new RecurringPlan("pro", 1, " ", "USD", 1, "YEAR", 1)))
                .isInstanceOf(PaymentProviderException.class).hasMessage("stripe_price_without_id");
        assertThat(body(0)).contains("product_data[name]=pro");
    }

    @Test
    void checkoutIsASubscriptionSessionCarryingTheUserAndPlan() {
        answers.add(new GatewayResponse(200, "{\"id\":\"cs_1\",\"url\":\"https://checkout.stripe.test/cs_1\"}"));

        RecurringCheckout c = provider.start(new RecurringStart("u1", "pro", "price_1", null, " "));

        assertThat(c).isEqualTo(new RecurringCheckout("cs_1", "https://checkout.stripe.test/cs_1"));
        assertThat(body(0)).contains("mode=subscription", "line_items[0][price]=price_1", "client_reference_id=u1",
                "success_url=https://app/ok", "cancel_url=https://app/no", "metadata[tsk_user]=u1",
                "subscription_data[metadata][tsk_plan]=pro");
        answers.add(new GatewayResponse(200, "{\"id\":\"cs_2\"}"));
        provider.start(new RecurringStart("u1", null, "price_1", "https://mine/ok", null));
        assertThat(body(1)).contains("success_url=https://mine/ok").doesNotContain("tsk_plan");
    }

    @Test
    void aPlanChangeSwapsThePriceOnTheSubscriptionItem() {
        answers.add(new GatewayResponse(200, "{\"items\":{\"data\":[{\"id\":\"si_1\"}]}}"));
        answers.add(new GatewayResponse(200, "{}"));
        provider.changePlan("sub_1", "price_2", true);
        assertThat(body(1)).contains("items[0][id]=si_1", "items[0][price]=price_2", "proration_behavior=none");

        answers.add(new GatewayResponse(200, "{\"items\":{\"data\":[{\"id\":\"si_1\"}]}}"));
        answers.add(new GatewayResponse(200, "{}"));
        provider.changePlan("sub_1", "price_3", false);
        assertThat(body(3)).contains("proration_behavior=create_prorations");

        answers.add(new GatewayResponse(200, "{\"items\":{\"data\":[]}}"));
        assertThatThrownBy(() -> provider.changePlan("sub_1", "price_2", true)).hasMessage("stripe_subscription_without_item");
    }

    @Test
    void cancellingAtPeriodEndOrNowAndAlreadyGone() {
        answers.add(new GatewayResponse(200, "{}"));
        provider.cancel("sub_1", true);
        assertThat(body(0)).isEqualTo("cancel_at_period_end=true");

        answers.add(new GatewayResponse(200, "{}"));
        provider.cancel("sub_1", false);
        assertThat(sent.get(1).method()).isEqualTo("DELETE");
        answers.add(new GatewayResponse(404, "{}"));
        provider.cancel("sub_1", false);
        answers.add(new GatewayResponse(500, "{}"));
        assertThatThrownBy(() -> provider.cancel("sub_1", false)).hasMessage("stripe_500_cancel_failed");
        answers.add(new GatewayResponse(400, "{\"error\":{\"code\":\"resource_missing\"}}"));
        assertThatThrownBy(() -> provider.cancel("sub_1", true)).hasMessage("stripe_400_resource_missing");
    }

    @Test
    void theStateIsReadFromEitherApiLayout() {
        answers.add(new GatewayResponse(200, "{\"status\":\"active\",\"current_period_end\":" + T + "}"));
        assertThat(provider.fetch("sub_1")).isEqualTo(new RecurringState("sub_1", RecurringState.Status.ACTIVE, Instant.ofEpochSecond(T)));

        answers.add(new GatewayResponse(200, "{\"status\":\"past_due\",\"items\":{\"data\":[{\"current_period_end\":" + T + "}]}}"));
        assertThat(provider.fetch("sub_1").currentPeriodEnd()).isEqualTo(Instant.ofEpochSecond(T));

        assertThat(StripeRecurringEvents.status("trialing")).isEqualTo(RecurringState.Status.ACTIVE);
        assertThat(StripeRecurringEvents.status("unpaid")).isEqualTo(RecurringState.Status.PAST_DUE);
        assertThat(StripeRecurringEvents.status("canceled")).isEqualTo(RecurringState.Status.CANCELLED);
        assertThat(StripeRecurringEvents.status("incomplete_expired")).isEqualTo(RecurringState.Status.CANCELLED);
        assertThat(StripeRecurringEvents.status("incomplete")).isEqualTo(RecurringState.Status.PENDING);
        assertThat(StripeRecurringEvents.status(null)).isEqualTo(RecurringState.Status.PENDING);
    }

    private static WebhookRequest signed(String body) {
        return new WebhookRequest(body, Map.of("Stripe-Signature", "t=" + T + ",v1=" + WebhookSignatures.hmacSha256Hex(SECRET, T + "." + body)));
    }

    private static String event(String type, String object) {
        return "{\"id\":\"evt_1\",\"type\":\"" + type + "\",\"created\":" + T + ",\"data\":{\"object\":" + object + "}}";
    }

    @Test
    void subscriptionWebhooksAreReadAfterTheSignatureCheck() {
        RecurringEvent activated = provider.parseWebhook(signed(event("checkout.session.completed",
                "{\"mode\":\"subscription\",\"subscription\":\"sub_1\",\"client_reference_id\":\"u1\",\"metadata\":{\"tsk_plan\":\"pro\"}}")));
        assertThat(activated.type()).isEqualTo(RecurringEvent.Type.ACTIVATED);
        assertThat(activated.subscriptionId()).isEqualTo("sub_1");
        assertThat(activated.userId()).isEqualTo("u1");
        assertThat(activated.planCode()).isEqualTo("pro");
        assertThat(activated.signedAt()).isEqualTo(Instant.ofEpochSecond(T));

        RecurringEvent renewed = provider.parseWebhook(signed(event("invoice.paid", "{\"parent\":{\"subscription_details\":"
                + "{\"subscription\":\"sub_1\",\"metadata\":{\"tsk_user\":\"u1\",\"tsk_plan\":\"pro\"}}},\"lines\":{\"data\":"
                + "[{\"period\":{\"end\":" + (T + 100) + "}}]}}")));
        assertThat(renewed.type()).isEqualTo(RecurringEvent.Type.RENEWED);
        assertThat(renewed.userId()).isEqualTo("u1");
        assertThat(renewed.periodEnd()).isEqualTo(Instant.ofEpochSecond(T + 100));

        RecurringEvent failed = provider.parseWebhook(signed(event("invoice.payment_failed", "{\"subscription\":\"sub_1\","
                + "\"subscription_details\":{\"metadata\":{}}}")));
        assertThat(failed.type()).isEqualTo(RecurringEvent.Type.PAYMENT_FAILED);
        assertThat(failed.subscriptionId()).isEqualTo("sub_1");

        RecurringEvent deleted = provider.parseWebhook(signed(event("customer.subscription.deleted",
                "{\"id\":\"sub_1\",\"metadata\":{\"tsk_user\":\"u1\"},\"current_period_end\":" + T + "}")));
        assertThat(deleted.type()).isEqualTo(RecurringEvent.Type.CANCELLED);
        assertThat(deleted.periodEnd()).isEqualTo(Instant.ofEpochSecond(T));
    }

    @Test
    void oneTimeAndOtherEventsAreIgnoredAndForgedOnesRefused() {
        assertThat(provider.parseWebhook(signed(event("checkout.session.completed", "{\"mode\":\"payment\"}"))).type())
                .isEqualTo(RecurringEvent.Type.IGNORED);
        assertThat(provider.parseWebhook(signed(event("invoice.paid", "{\"lines\":{}}"))).type()).isEqualTo(RecurringEvent.Type.IGNORED);
        assertThat(provider.parseWebhook(signed(event("customer.created", "{}"))).detail()).isEqualTo("customer.created");
        assertThatThrownBy(() -> provider.parseWebhook(new WebhookRequest("{}", Map.of()))).isInstanceOf(WebhookSignatureException.class);
    }
}
