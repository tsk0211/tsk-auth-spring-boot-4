package dev.tsk.payments.razorpay;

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

import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RazorpayRecurringProviderTest {

    private static final String SECRET = "rzp_webhook_secret";
    private static final long T = 1_797_000_000L;

    private final List<GatewayRequest> sent = new ArrayList<>();
    private final Deque<GatewayResponse> answers = new ArrayDeque<>();
    private final TskRazorpayProperties props = new TskRazorpayProperties();
    private final RazorpayRecurringProvider provider;

    RazorpayRecurringProviderTest() {
        props.setWebhookSecret(SECRET);
        props.setRecurringTotalCount(24);
        provider = new RazorpayRecurringProvider(props, new RazorpayClient(r -> { sent.add(r); return answers.pop(); }, new ObjectMapper(),
                "https://api.razorpay.test", "rzp_test_key", "secret"));
    }

    @Test
    void aPlanPriceBecomesARazorpayPlan() {
        answers.add(new GatewayResponse(200, "{\"id\":\"plan_1\"}"));

        assertThat(provider.createPlan(new RecurringPlan("pro", 2, "Pro", "inr", 49_900, "MONTH", 1))).isEqualTo("plan_1");

        assertThat(sent.get(0).uri().getPath()).isEqualTo("/v1/plans");
        assertThat(sent.get(0).body()).contains("\"period\":\"monthly\"", "\"interval\":1", "\"amount\":49900", "\"currency\":\"INR\"",
                "\"name\":\"Pro\"", "\"tsk_plan\":\"pro\"");
        assertThat(provider.id()).isEqualTo("razorpay");
        answers.add(new GatewayResponse(200, "{}"));
        assertThatThrownBy(() -> provider.createPlan(new RecurringPlan("pro", 2, null, "INR", 1, "YEAR", 1)))
                .isInstanceOf(PaymentProviderException.class).hasMessage("razorpay_plan_without_id");
        assertThat(sent.get(1).body()).contains("\"name\":\"pro\"", "\"period\":\"yearly\"");
    }

    @Test
    void periodsMapToRazorpaysNames() {
        assertThat(RazorpayRecurringProvider.period("day")).isEqualTo("daily");
        assertThat(RazorpayRecurringProvider.period("WEEK")).isEqualTo("weekly");
        assertThatThrownBy(() -> RazorpayRecurringProvider.period("ONE_TIME")).isInstanceOf(IllegalArgumentException.class);
        assertThat(RazorpayRecurringProvider.at(0)).isNull();
    }

    @Test
    void checkoutIsASubscriptionWithTheUserInItsNotes() {
        answers.add(new GatewayResponse(200, "{\"id\":\"sub_1\",\"short_url\":\"https://rzp.io/i/x\"}"));

        RecurringCheckout c = provider.start(new RecurringStart("u1", "pro", "plan_1", null, null));

        assertThat(c).isEqualTo(new RecurringCheckout("sub_1", "https://rzp.io/i/x"));
        assertThat(sent.get(0).body()).contains("\"plan_id\":\"plan_1\"", "\"total_count\":24", "\"tsk_user\":\"u1\"", "\"tsk_plan\":\"pro\"");
        answers.add(new GatewayResponse(200, "{}"));
        provider.start(new RecurringStart("u1", null, "plan_1", null, null));
        assertThat(sent.get(1).body()).doesNotContain("tsk_plan");
    }

    @Test
    void aPlanChangeIsScheduledNowOrAtTheCycleEnd() {
        answers.add(new GatewayResponse(200, "{}"));
        provider.changePlan("sub_1", "plan_2", true);
        assertThat(sent.get(0).method()).isEqualTo("PATCH");
        assertThat(sent.get(0).body()).contains("\"plan_id\":\"plan_2\"", "\"schedule_change_at\":\"cycle_end\"");
        answers.add(new GatewayResponse(200, "{}"));
        provider.changePlan("sub_1", "plan_2", false);
        assertThat(sent.get(1).body()).contains("\"schedule_change_at\":\"now\"");
    }

    @Test
    void cancellingIsSafeOnOneAlreadyCancelled() {
        answers.add(new GatewayResponse(200, "{}"));
        provider.cancel("sub_1", true);
        assertThat(sent.get(0).body()).contains("\"cancel_at_cycle_end\":1");

        answers.add(new GatewayResponse(400, "{}"));
        answers.add(new GatewayResponse(200, "{\"status\":\"cancelled\"}"));
        provider.cancel("sub_1", false);

        answers.add(new GatewayResponse(502, "{}"));
        answers.add(new GatewayResponse(200, "{\"status\":\"active\"}"));
        assertThatThrownBy(() -> provider.cancel("sub_1", false)).hasMessage("razorpay_502_cancel_failed");
    }

    @Test
    void theStateIsReadFromTheSubscription() {
        answers.add(new GatewayResponse(200, "{\"status\":\"active\",\"current_end\":" + T + "}"));
        assertThat(provider.fetch("sub_1")).isEqualTo(new RecurringState("sub_1", RecurringState.Status.ACTIVE, Instant.ofEpochSecond(T)));
        assertThat(RazorpayRecurringEvents.status("halted")).isEqualTo(RecurringState.Status.PAST_DUE);
        assertThat(RazorpayRecurringEvents.status("completed")).isEqualTo(RecurringState.Status.CANCELLED);
        assertThat(RazorpayRecurringEvents.status("authenticated")).isEqualTo(RecurringState.Status.PENDING);
        assertThat(RazorpayRecurringEvents.status(null)).isEqualTo(RecurringState.Status.PENDING);
    }

    private static WebhookRequest signed(String event, String sub) {
        String body = "{\"event\":\"" + event + "\",\"created_at\":" + T + ",\"payload\":{\"subscription\":{\"entity\":" + sub + "}}}";
        return new WebhookRequest(body, Map.of("X-Razorpay-Signature", WebhookSignatures.hmacSha256Hex(SECRET, body),
                "X-Razorpay-Event-Id", "evt_" + event));
    }

    @Test
    void subscriptionWebhooksAreReadAfterTheSignatureCheck() {
        String sub = "{\"id\":\"sub_1\",\"current_end\":" + (T + 100) + ",\"notes\":{\"tsk_user\":\"u1\",\"tsk_plan\":\"pro\"}}";
        RecurringEvent e = provider.parseWebhook(signed("subscription.activated", sub));
        assertThat(e).isEqualTo(new RecurringEvent("evt_subscription.activated", RecurringEvent.Type.ACTIVATED, "sub_1", "u1", "pro",
                Instant.ofEpochSecond(T + 100), Instant.ofEpochSecond(T), null, "subscription.activated"));
        assertThat(provider.parseWebhook(signed("subscription.charged", sub)).type()).isEqualTo(RecurringEvent.Type.RENEWED);
        assertThat(provider.parseWebhook(signed("subscription.pending", sub)).type()).isEqualTo(RecurringEvent.Type.PAYMENT_FAILED);
        assertThat(provider.parseWebhook(signed("subscription.halted", sub)).type()).isEqualTo(RecurringEvent.Type.PAYMENT_FAILED);
        assertThat(provider.parseWebhook(signed("subscription.cancelled", sub)).type()).isEqualTo(RecurringEvent.Type.CANCELLED);
        assertThat(provider.parseWebhook(signed("subscription.completed", sub)).type()).isEqualTo(RecurringEvent.Type.CANCELLED);
        assertThat(provider.parseWebhook(signed("payment.captured", sub)).type()).isEqualTo(RecurringEvent.Type.IGNORED);
        assertThat(provider.parseWebhook(signed("subscription.charged", "{}")).type()).isEqualTo(RecurringEvent.Type.IGNORED);
        assertThatThrownBy(() -> provider.parseWebhook(new WebhookRequest("{}", Map.of()))).isInstanceOf(WebhookSignatureException.class);
        assertThatThrownBy(() -> provider.parseWebhook(new WebhookRequest("{}", Map.of("X-Razorpay-Signature", "00"))))
                .isInstanceOf(WebhookSignatureException.class);
    }
}
