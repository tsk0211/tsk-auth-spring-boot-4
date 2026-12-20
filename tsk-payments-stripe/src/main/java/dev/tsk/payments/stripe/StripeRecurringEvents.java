package dev.tsk.payments.stripe;

import com.fasterxml.jackson.databind.JsonNode;
import dev.tsk.payments.recurring.RecurringEvent;
import dev.tsk.payments.recurring.RecurringState;

import java.time.Instant;

import static dev.tsk.payments.stripe.StripeRecurringProvider.META_PLAN;
import static dev.tsk.payments.stripe.StripeRecurringProvider.META_USER;

/**
 * Reads Stripe's subscription webhooks, after the signature was checked. Handles both the older invoice layout
 * ({@code invoice.subscription}, {@code invoice.subscription_details}) and the newer one
 * ({@code invoice.parent.subscription_details}).
 */
final class StripeRecurringEvents {

    private StripeRecurringEvents() {
    }

    static RecurringEvent read(Instant signedAt, JsonNode root) {
        String eventId = text(root, "id");
        String type = root.path("type").asText("");
        JsonNode o = root.path("data").path("object");
        Instant at = epoch(root.path("created"));
        return switch (type) {
            case "checkout.session.completed" -> "subscription".equals(o.path("mode").asText())
                    ? new RecurringEvent(eventId, RecurringEvent.Type.ACTIVATED, text(o, "subscription"),
                    first(text(o, "client_reference_id"), text(o.path("metadata"), META_USER)), text(o.path("metadata"), META_PLAN),
                    null, at, signedAt, type)
                    : RecurringEvent.ignored(eventId, type + "_not_subscription");
            case "invoice.paid" -> invoice(eventId, RecurringEvent.Type.RENEWED, o, at, signedAt, type);
            case "invoice.payment_failed" -> invoice(eventId, RecurringEvent.Type.PAYMENT_FAILED, o, at, signedAt, type);
            case "customer.subscription.deleted" -> new RecurringEvent(eventId, RecurringEvent.Type.CANCELLED, text(o, "id"),
                    text(o.path("metadata"), META_USER), text(o.path("metadata"), META_PLAN), periodEnd(o), at, signedAt, type);
            default -> RecurringEvent.ignored(eventId, type);
        };
    }

    private static RecurringEvent invoice(String eventId, RecurringEvent.Type type, JsonNode invoice, Instant at, Instant signedAt,
                                          String detail) {
        JsonNode details = invoice.path("parent").path("subscription_details");
        if (details.isMissingNode()) details = invoice.path("subscription_details");
        String subscription = first(text(invoice, "subscription"), text(details, "subscription"));
        if (subscription == null) return RecurringEvent.ignored(eventId, detail + "_not_subscription");
        JsonNode meta = details.path("metadata");
        Instant end = epoch(invoice.path("lines").path("data").path(0).path("period").path("end"));
        return new RecurringEvent(eventId, type, subscription, text(meta, META_USER), text(meta, META_PLAN), end, at, signedAt, detail);
    }

    static RecurringState.Status status(String stripeStatus) {
        if (stripeStatus == null) return RecurringState.Status.PENDING;
        return switch (stripeStatus) {
            case "active", "trialing" -> RecurringState.Status.ACTIVE;
            case "past_due", "unpaid" -> RecurringState.Status.PAST_DUE;
            case "canceled", "incomplete_expired" -> RecurringState.Status.CANCELLED;
            default -> RecurringState.Status.PENDING;
        };
    }

    /** The current period's end: on the subscription in older API versions, on its first item in newer ones. */
    static Instant periodEnd(JsonNode sub) {
        Instant top = epoch(sub.path("current_period_end"));
        return top != null ? top : epoch(sub.path("items").path("data").path(0).path("current_period_end"));
    }

    static Instant epoch(JsonNode node) {
        return node != null && node.canConvertToLong() && node.asLong() > 0 ? Instant.ofEpochSecond(node.asLong()) : null;
    }

    static String text(JsonNode node, String field) {
        JsonNode value = node == null ? null : node.path(field);
        return value != null && value.isTextual() && !value.asText().isBlank() ? value.asText() : null;
    }

    private static String first(String a, String b) {
        return a != null ? a : b;
    }
}
