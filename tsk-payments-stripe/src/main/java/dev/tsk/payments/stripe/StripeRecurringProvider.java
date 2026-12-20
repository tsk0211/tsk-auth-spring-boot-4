package dev.tsk.payments.stripe;

import com.fasterxml.jackson.databind.JsonNode;
import dev.tsk.payments.port.PaymentIdGenerator;
import dev.tsk.payments.recurring.RecurringCheckout;
import dev.tsk.payments.recurring.RecurringEvent;
import dev.tsk.payments.recurring.RecurringPlan;
import dev.tsk.payments.recurring.RecurringProvider;
import dev.tsk.payments.recurring.RecurringStart;
import dev.tsk.payments.recurring.RecurringState;
import dev.tsk.payments.spi.PaymentProviderException;
import dev.tsk.payments.spi.WebhookRequest;
import dev.tsk.payments.spi.http.GatewayResponse;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static dev.tsk.payments.stripe.StripeRecurringEvents.text;

/**
 * Stripe Subscriptions. A plan price becomes a recurring Stripe Price (with its own product); a buyer subscribes on a
 * Checkout Session in {@code subscription} mode, whose metadata carries the user and plan; Stripe then bills every period
 * and reports it through the recurring webhook.
 */
public class StripeRecurringProvider implements RecurringProvider {

    static final String META_USER = "tsk_user";
    static final String META_PLAN = "tsk_plan";

    private final TskStripeProperties props;
    private final StripeClient client;
    private final StripeWebhookReader signatures;
    private final PaymentIdGenerator ids;

    public StripeRecurringProvider(TskStripeProperties props, StripeClient client, PaymentIdGenerator ids) {
        this.props = props;
        this.client = client;
        this.ids = ids;
        this.signatures = new StripeWebhookReader(client, props.getWebhookSecret());
    }

    @Override
    public String id() {
        return TskStripeProvider.PROVIDER_ID;
    }

    @Override
    public String createPlan(RecurringPlan plan) {
        List<Map.Entry<String, String>> form = new ArrayList<>();
        form.add(Map.entry("currency", plan.currency().toLowerCase(Locale.ROOT)));
        form.add(Map.entry("unit_amount", String.valueOf(plan.amountMinor())));
        form.add(Map.entry("recurring[interval]", plan.interval().toLowerCase(Locale.ROOT)));
        form.add(Map.entry("recurring[interval_count]", String.valueOf(plan.intervalCount())));
        form.add(Map.entry("product_data[name]", plan.name() == null || plan.name().isBlank() ? plan.code() : plan.name()));
        form.add(Map.entry("metadata[" + META_PLAN + "]", plan.code()));
        form.add(Map.entry("metadata[tsk_plan_version]", String.valueOf(plan.version())));
        String id = text(client.create("/v1/prices", form, "tsk-price-" + plan.key()), "id");
        if (id == null) throw new PaymentProviderException("stripe_price_without_id", false);
        return id;
    }

    @Override
    public RecurringCheckout start(RecurringStart start) {
        List<Map.Entry<String, String>> form = new ArrayList<>();
        form.add(Map.entry("mode", "subscription"));
        form.add(Map.entry("line_items[0][price]", start.providerPlanId()));
        form.add(Map.entry("line_items[0][quantity]", "1"));
        form.add(Map.entry("client_reference_id", start.userId()));
        form.add(Map.entry("success_url", orDefault(start.successUrl(), props.getSuccessUrl())));
        form.add(Map.entry("cancel_url", orDefault(start.cancelUrl(), props.getCancelUrl())));
        for (String prefix : List.of("metadata", "subscription_data[metadata]")) {
            form.add(Map.entry(prefix + "[" + META_USER + "]", start.userId()));
            if (start.planCode() != null) form.add(Map.entry(prefix + "[" + META_PLAN + "]", start.planCode()));
        }
        JsonNode session = client.create("/v1/checkout/sessions", form, "tsk-sub-" + ids.newPaymentId());
        return new RecurringCheckout(text(session, "id"), text(session, "url"));
    }

    @Override
    public void changePlan(String subscriptionId, String providerPlanId, boolean atPeriodEnd) {
        JsonNode sub = client.get("/v1/subscriptions/" + subscriptionId);
        String itemId = text(sub.path("items").path("data").path(0), "id");
        if (itemId == null) throw new PaymentProviderException("stripe_subscription_without_item", false);
        client.update("/v1/subscriptions/" + subscriptionId, List.of(
                Map.entry("items[0][id]", itemId),
                Map.entry("items[0][price]", providerPlanId),
                // At period end: no proration, so the new price is charged from the next invoice.
                Map.entry("proration_behavior", atPeriodEnd ? "none" : "create_prorations")), "tsk-change-" + ids.newPaymentId());
    }

    @Override
    public void cancel(String subscriptionId, boolean atPeriodEnd) {
        if (atPeriodEnd) {
            client.update("/v1/subscriptions/" + subscriptionId, List.of(Map.entry("cancel_at_period_end", "true")),
                    "tsk-cancel-" + ids.newPaymentId());
            return;
        }
        GatewayResponse r = client.deleteRaw("/v1/subscriptions/" + subscriptionId);
        // 404: already gone. Anything else that is not a success is an error.
        if (!r.ok() && r.status() != 404) throw new PaymentProviderException("stripe_" + r.status() + "_cancel_failed", r.status() >= 500);
    }

    @Override
    public RecurringState fetch(String subscriptionId) {
        JsonNode sub = client.get("/v1/subscriptions/" + subscriptionId);
        return new RecurringState(subscriptionId, StripeRecurringEvents.status(text(sub, "status")), StripeRecurringEvents.periodEnd(sub));
    }

    @Override
    public RecurringEvent parseWebhook(WebhookRequest request) {
        return StripeRecurringEvents.read(signatures.verify(request.header("stripe-signature"), request.body()),
                client.parse(request.body()));
    }

    private static String orDefault(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value;
    }
}
