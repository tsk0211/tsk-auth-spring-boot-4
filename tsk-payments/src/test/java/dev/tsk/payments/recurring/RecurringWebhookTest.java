package dev.tsk.payments.recurring;

import dev.tsk.payments.spi.WebhookRequest;
import dev.tsk.payments.spi.WebhookSignatureException;
import dev.tsk.payments.store.InMemoryWebhookEventStore;
import dev.tsk.payments.verify.WebhookRejectedException;
import dev.tsk.payments.web.TskRecurringWebhookController;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Recurring-billing webhooks: verified by the gateway, claimed once, handed to every listener. */
class RecurringWebhookTest {

    private static final Instant NOW = Instant.parse("2026-12-19T00:00:00Z");

    private RecurringEvent next;
    private final List<String> heard = new ArrayList<>();

    private final RecurringProvider gateway = new RecurringProvider() {
        @Override public String id() { return "stripe"; }
        @Override public String createPlan(RecurringPlan plan) { return "price_1"; }
        @Override public RecurringCheckout start(RecurringStart start) { return new RecurringCheckout("cs", "https://x"); }
        @Override public void changePlan(String s, String p, boolean e) { }
        @Override public void cancel(String s, boolean e) { }
        @Override public RecurringState fetch(String s) { return new RecurringState(s, RecurringState.Status.ACTIVE, NOW); }
        @Override public RecurringEvent parseWebhook(WebhookRequest r) {
            if (r.body().contains("forged")) throw new WebhookSignatureException("signature_mismatch");
            return next;
        }
    };

    private final InMemoryWebhookEventStore events = new InMemoryWebhookEventStore();
    private final TskRecurringWebhookHandler handler = new TskRecurringWebhookHandler(new RecurringProviders(List.of(gateway)),
            List.of((p, e) -> heard.add(p + " " + e.type() + " " + e.subscriptionId())), events, null, null,
            Clock.fixed(NOW, ZoneOffset.UTC));

    private static RecurringEvent event(String id, RecurringEvent.Type type, Instant signedAt) {
        return new RecurringEvent(id, type, "sub_1", "u1", "pro", NOW.plusSeconds(60), NOW, signedAt, "x");
    }

    private static WebhookRequest body(String body) {
        return new WebhookRequest(body, Map.of());
    }

    @Test
    void aVerifiedEventReachesTheListenersOnce() {
        next = event("evt_1", RecurringEvent.Type.RENEWED, NOW);

        assertThat(handler.handle("stripe", body("{}"))).isEqualTo("processed");
        assertThat(handler.handle("stripe", body("{}"))).isEqualTo("duplicate");
        assertThat(heard).containsExactly("stripe RENEWED sub_1");
    }

    @Test
    void unknownForgedStaleAndUselessEventsAreRefusedOrIgnored() {
        assertThatThrownBy(() -> handler.handle("paypal", body("{}"))).isInstanceOf(WebhookRejectedException.class)
                .hasMessage("unknown_provider");
        assertThatThrownBy(() -> handler.handle("stripe", body("forged"))).hasMessage("invalid_signature");
        next = event("evt_2", RecurringEvent.Type.RENEWED, NOW.minus(Duration.ofMinutes(6)));
        assertThatThrownBy(() -> handler.handle("stripe", body("{}"))).hasMessage("stale_signature");
        next = event(" ", RecurringEvent.Type.RENEWED, null);
        assertThatThrownBy(() -> handler.handle("stripe", body("{}"))).hasMessage("missing_event_id");
        next = event(null, RecurringEvent.Type.RENEWED, null);
        assertThatThrownBy(() -> handler.handle("stripe", body("{}"))).hasMessage("missing_event_id");
        next = RecurringEvent.ignored("evt_3", "customer.created");
        assertThat(handler.handle("stripe", body("{}"))).isEqualTo("ignored");
        next = null;
        assertThat(handler.handle("stripe", body("{}"))).isEqualTo("ignored");
        assertThat(heard).isEmpty();
    }

    @Test
    void aListenerFailureIsPassedOnSoTheGatewayRetries() {
        TskRecurringWebhookHandler failing = new TskRecurringWebhookHandler(new RecurringProviders(List.of(gateway)),
                List.of((p, e) -> { throw new IllegalStateException("db down"); }), events, Duration.ofMinutes(1), Duration.ofMinutes(1),
                Clock.fixed(NOW, ZoneOffset.UTC));
        next = event("evt_4", RecurringEvent.Type.PAYMENT_FAILED, null);

        assertThatThrownBy(() -> failing.handle("stripe", body("{}"))).hasMessage("db down");
        assertThat(handler.handle("stripe", body("{}"))).as("claimed again after the failure").isEqualTo("processed");
        assertThat(new TskRecurringWebhookHandler(new RecurringProviders(null), null, events, null, null, Clock.systemUTC()))
                .isNotNull();
    }

    @Test
    void theEndpointAnswersWithAShortStatusAndNeverTheBody() {
        TskRecurringWebhookController controller = new TskRecurringWebhookController(handler, 10);
        next = event("evt_5", RecurringEvent.Type.ACTIVATED, null);

        assertThat(controller.receive("stripe", request("{}")).getBody()).isEqualTo(Map.of("status", "processed"));
        assertThat(controller.receive("paypal", request("{}")).getStatusCode().value()).isEqualTo(404);
        assertThat(controller.receive("stripe", request("x".repeat(2_000))).getStatusCode().value()).isEqualTo(413);
        TskRecurringWebhookController broken = new TskRecurringWebhookController((p, r) -> { throw new IllegalStateException("x"); }, 2048);
        assertThat(broken.receive("stripe", request("{}")).getStatusCode().value()).isEqualTo(503);
    }

    @Test
    void anUnreadableBodyIsABadRequest() {
        jakarta.servlet.http.HttpServletRequest r = Mockito.mock(jakarta.servlet.http.HttpServletRequest.class);
        try {
            Mockito.when(r.getInputStream()).thenThrow(new java.io.IOException("reset"));
        } catch (java.io.IOException e) {
            throw new AssertionError(e);
        }
        assertThat(new TskRecurringWebhookController(handler, 2048).receive("stripe", r).getStatusCode().value()).isEqualTo(400);
    }

    @Test
    void aPlanKeyNamesTheCodeVersionAndPriceAndBadPlansAreRefused() {
        assertThat(new RecurringPlan("pro", 2, "Pro", "INR", 100, "MONTH", 0).key()).isEqualTo("pro-v2-INR-MONTH-1");
        assertThatThrownBy(() -> new RecurringPlan(" ", 1, null, "INR", 1, "MONTH", 1)).hasMessage("code is required");
        assertThatThrownBy(() -> new RecurringPlan("p", 1, null, null, 1, "MONTH", 1)).hasMessage("currency is required");
        assertThatThrownBy(() -> new RecurringPlan("p", 1, null, "INR", 0, "MONTH", 1)).hasMessage("amountMinor must be positive");
        assertThatThrownBy(() -> new RecurringPlan("p", 1, null, "INR", 1, " ", 1)).hasMessage("interval is required");
        assertThatThrownBy(() -> new RecurringStart(" ", "p", "x", null, null)).hasMessage("userId is required");
        assertThatThrownBy(() -> new RecurringStart("u", "p", null, null, null)).hasMessage("providerPlanId is required");
        assertThat(new RecurringState("s", RecurringState.Status.ACTIVE, null).paidUntil(NOW)).isFalse();
        assertThat(new RecurringProviders(List.of(gateway)).all()).hasSize(1);
    }

    private static MockHttpServletRequest request(String body) {
        MockHttpServletRequest r = new MockHttpServletRequest("POST", "/tsk/payments/webhook/stripe/recurring");
        r.setContent(body.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        r.addHeader("Stripe-Signature", "t=1,v1=x");
        return r;
    }
}
