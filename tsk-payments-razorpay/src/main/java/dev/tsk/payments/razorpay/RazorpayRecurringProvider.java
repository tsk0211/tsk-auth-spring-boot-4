package dev.tsk.payments.razorpay;

import com.fasterxml.jackson.databind.JsonNode;
import dev.tsk.payments.recurring.RecurringCheckout;
import dev.tsk.payments.recurring.RecurringEvent;
import dev.tsk.payments.recurring.RecurringPlan;
import dev.tsk.payments.recurring.RecurringProvider;
import dev.tsk.payments.recurring.RecurringStart;
import dev.tsk.payments.recurring.RecurringState;
import dev.tsk.payments.spi.PaymentProviderException;
import dev.tsk.payments.spi.WebhookRequest;
import dev.tsk.payments.spi.http.GatewayResponse;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Razorpay Subscriptions. A plan price becomes a Razorpay Plan; a buyer subscribes on the subscription's hosted page
 * ({@code short_url}), whose notes carry the user and plan; Razorpay then charges every cycle (UPI AutoPay, card or
 * e-mandate) and reports it through the recurring webhook.
 */
public class RazorpayRecurringProvider implements RecurringProvider {

    static final String NOTE_USER = "tsk_user";
    static final String NOTE_PLAN = "tsk_plan";

    private final TskRazorpayProperties props;
    private final RazorpayClient client;
    private final RazorpayWebhookReader signatures;

    public RazorpayRecurringProvider(TskRazorpayProperties props, RazorpayClient client) {
        this.props = props;
        this.client = client;
        this.signatures = new RazorpayWebhookReader(client, props.getWebhookSecret());
    }

    @Override
    public String id() {
        return TskRazorpayProvider.PROVIDER_ID;
    }

    @Override
    public String createPlan(RecurringPlan plan) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("name", plan.name() == null || plan.name().isBlank() ? plan.code() : plan.name());
        item.put("amount", plan.amountMinor());
        item.put("currency", plan.currency().toUpperCase(Locale.ROOT));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("period", period(plan.interval()));
        body.put("interval", plan.intervalCount());
        body.put("item", item);
        body.put("notes", Map.of(NOTE_PLAN, plan.code(), "tsk_plan_version", String.valueOf(plan.version()), "tsk_key", plan.key()));
        String id = RazorpayRecurringEvents.text(client.post("/v1/plans", body), "id");
        if (id == null) throw new PaymentProviderException("razorpay_plan_without_id", false);
        return id;
    }

    @Override
    public RecurringCheckout start(RecurringStart start) {
        Map<String, Object> notes = new LinkedHashMap<>();
        notes.put(NOTE_USER, start.userId());
        if (start.planCode() != null) notes.put(NOTE_PLAN, start.planCode());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("plan_id", start.providerPlanId());
        body.put("total_count", Math.max(1, props.getRecurringTotalCount()));
        body.put("customer_notify", 1);
        body.put("notes", notes);
        JsonNode sub = client.post("/v1/subscriptions", body);
        return new RecurringCheckout(RazorpayRecurringEvents.text(sub, "id"), RazorpayRecurringEvents.text(sub, "short_url"));
    }

    @Override
    public void changePlan(String subscriptionId, String providerPlanId, boolean atPeriodEnd) {
        client.patch("/v1/subscriptions/" + subscriptionId, Map.of("plan_id", providerPlanId,
                "schedule_change_at", atPeriodEnd ? "cycle_end" : "now"));
    }

    @Override
    public void cancel(String subscriptionId, boolean atPeriodEnd) {
        GatewayResponse r = client.postRaw("/v1/subscriptions/" + subscriptionId + "/cancel",
                Map.of("cancel_at_cycle_end", atPeriodEnd ? 1 : 0));
        if (r.ok()) return;
        RecurringState now = fetch(subscriptionId);
        // Already cancelled or finished at the gateway: nothing left to do.
        if (now.status() != RecurringState.Status.CANCELLED) {
            throw new PaymentProviderException("razorpay_" + r.status() + "_cancel_failed", r.status() >= 500);
        }
    }

    @Override
    public RecurringState fetch(String subscriptionId) {
        JsonNode sub = client.get("/v1/subscriptions/" + subscriptionId);
        return new RecurringState(subscriptionId, RazorpayRecurringEvents.status(RazorpayRecurringEvents.text(sub, "status")),
                RazorpayRecurringEvents.epoch(sub.path("current_end")));
    }

    @Override
    public RecurringEvent parseWebhook(WebhookRequest request) {
        signatures.verify(request);
        return RazorpayRecurringEvents.read(request.header("x-razorpay-event-id"), client.parse(request.body()));
    }

    static String period(String interval) {
        return switch (interval.toUpperCase(Locale.ROOT)) {
            case "DAY" -> "daily";
            case "WEEK" -> "weekly";
            case "MONTH" -> "monthly";
            case "YEAR" -> "yearly";
            default -> throw new IllegalArgumentException("Razorpay has no recurring period for " + interval);
        };
    }

    static Instant at(long epochSeconds) {
        return epochSeconds > 0 ? Instant.ofEpochSecond(epochSeconds) : null;
    }
}
