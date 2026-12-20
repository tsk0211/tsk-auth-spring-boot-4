package dev.tsk.payments.razorpay;

import com.fasterxml.jackson.databind.JsonNode;
import dev.tsk.payments.recurring.RecurringEvent;
import dev.tsk.payments.recurring.RecurringState;

import java.time.Instant;

import static dev.tsk.payments.razorpay.RazorpayRecurringProvider.NOTE_PLAN;
import static dev.tsk.payments.razorpay.RazorpayRecurringProvider.NOTE_USER;

/**
 * Reads Razorpay's {@code subscription.*} webhooks, after the signature was checked. {@code halted} (Razorpay stopped
 * retrying) counts as a failed payment, so the application's own retry window decides when to end it.
 */
final class RazorpayRecurringEvents {

    private RazorpayRecurringEvents() {
    }

    static RecurringEvent read(String eventId, JsonNode root) {
        String event = root.path("event").asText("");
        JsonNode sub = root.path("payload").path("subscription").path("entity");
        RecurringEvent.Type type = switch (event) {
            case "subscription.activated" -> RecurringEvent.Type.ACTIVATED;
            case "subscription.charged" -> RecurringEvent.Type.RENEWED;
            case "subscription.pending", "subscription.halted" -> RecurringEvent.Type.PAYMENT_FAILED;
            case "subscription.cancelled", "subscription.completed" -> RecurringEvent.Type.CANCELLED;
            default -> RecurringEvent.Type.IGNORED;
        };
        if (type == RecurringEvent.Type.IGNORED || text(sub, "id") == null) return RecurringEvent.ignored(eventId, event);
        JsonNode notes = sub.path("notes");
        return new RecurringEvent(eventId, type, text(sub, "id"), text(notes, NOTE_USER), text(notes, NOTE_PLAN),
                epoch(sub.path("current_end")), epoch(root.path("created_at")), null, event);
    }

    static RecurringState.Status status(String razorpayStatus) {
        if (razorpayStatus == null) return RecurringState.Status.PENDING;
        return switch (razorpayStatus) {
            case "active" -> RecurringState.Status.ACTIVE;
            case "pending", "halted" -> RecurringState.Status.PAST_DUE;
            case "cancelled", "completed", "expired" -> RecurringState.Status.CANCELLED;
            default -> RecurringState.Status.PENDING;
        };
    }

    static Instant epoch(JsonNode node) {
        return node != null && node.canConvertToLong() ? RazorpayRecurringProvider.at(node.asLong()) : null;
    }

    static String text(JsonNode node, String field) {
        JsonNode value = node == null ? null : node.path(field);
        return value != null && value.isTextual() && !value.asText().isBlank() ? value.asText() : null;
    }
}
