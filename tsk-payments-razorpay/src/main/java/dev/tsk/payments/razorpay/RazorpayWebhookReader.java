package dev.tsk.payments.razorpay;

import com.fasterxml.jackson.databind.JsonNode;
import dev.tsk.payments.spi.PaymentEvent;
import dev.tsk.payments.spi.PaymentEventType;
import dev.tsk.payments.spi.WebhookRequest;
import dev.tsk.payments.spi.WebhookSignatureException;
import dev.tsk.payments.spi.http.WebhookSignatures;

import java.time.Instant;
import java.util.Locale;

/**
 * Checks a Razorpay webhook's {@code X-Razorpay-Signature} (HMAC-SHA256 of the raw body with the webhook secret) and only
 * then reads it. Razorpay signs no timestamp, so replays are stopped by the event id ({@code X-Razorpay-Event-Id}).
 * {@code payment.failed} is not used: it names no order this module opened, and a failed attempt leaves the order open.
 */
class RazorpayWebhookReader {

    private final RazorpayClient client;
    private final String webhookSecret;

    RazorpayWebhookReader(RazorpayClient client, String webhookSecret) {
        this.client = client;
        this.webhookSecret = webhookSecret;
    }

    PaymentEvent read(WebhookRequest request) {
        verify(request);
        String eventId = request.header("x-razorpay-event-id");
        JsonNode root = client.parse(request.body());
        String event = root.path("event").asText("");
        Instant occurredAt = epoch(root.path("created_at"));
        JsonNode payload = root.path("payload");
        JsonNode payment = payload.path("payment").path("entity");
        return switch (event) {
            case "payment_link.paid" -> paid(eventId, entityId(payload, "payment_link"), payment, occurredAt, event);
            case "qr_code.credited" -> paid(eventId, entityId(payload, "qr_code"), payment, occurredAt, event);
            case "payment_link.expired", "payment_link.cancelled" ->
                    closed(eventId, entityId(payload, "payment_link"), occurredAt, event);
            case "qr_code.closed" -> closed(eventId, entityId(payload, "qr_code"), occurredAt, event);
            case "refund.processed" -> refunded(eventId, payload.path("refund").path("entity"), payment, occurredAt);
            case "payment.dispute.created" -> disputed(eventId, payload.path("dispute").path("entity"), occurredAt);
            default -> PaymentEvent.ignored(eventId, event);
        };
    }

    /** Checks {@code X-Razorpay-Signature} over the raw body; throws when it is missing or wrong. */
    void verify(WebhookRequest request) {
        String given = request.header("x-razorpay-signature");
        if (given == null || given.isBlank()) throw new WebhookSignatureException("missing_signature");
        if (!WebhookSignatures.sameHex(WebhookSignatures.hmacSha256Hex(webhookSecret, request.body()), given)) {
            throw new WebhookSignatureException("signature_mismatch");
        }
    }

    private static PaymentEvent paid(String eventId, String orderId, JsonNode payment, Instant at, String event) {
        return new PaymentEvent(eventId, PaymentEventType.SUCCEEDED, orderId, text(payment, "id"), currency(payment),
                payment.path("amount").asLong(), false, at, null, event);
    }

    private static PaymentEvent closed(String eventId, String orderId, Instant at, String event) {
        return new PaymentEvent(eventId, PaymentEventType.EXPIRED, orderId, null, null, 0, false, at, null, event);
    }

    private static PaymentEvent refunded(String eventId, JsonNode refund, JsonNode payment, Instant at) {
        long paymentAmount = payment.path("amount").asLong(0);
        boolean full = paymentAmount > 0 && payment.path("amount_refunded").asLong(0) >= paymentAmount;
        return new PaymentEvent(eventId, PaymentEventType.REFUNDED, null, text(refund, "payment_id"), currency(refund),
                refund.path("amount").asLong(), full, at, null, "refund.processed");
    }

    private static PaymentEvent disputed(String eventId, JsonNode dispute, Instant at) {
        return new PaymentEvent(eventId, PaymentEventType.DISPUTED, null, text(dispute, "payment_id"), currency(dispute),
                dispute.path("amount").asLong(), false, at, null, "payment.dispute.created");
    }

    private static String entityId(JsonNode payload, String name) {
        return text(payload.path(name).path("entity"), "id");
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.path(field);
        return value.isTextual() && !value.asText().isBlank() ? value.asText() : null;
    }

    private static String currency(JsonNode node) {
        String value = text(node, "currency");
        return value == null ? null : value.toUpperCase(Locale.ROOT);
    }

    private static Instant epoch(JsonNode node) {
        return node.canConvertToLong() ? Instant.ofEpochSecond(node.asLong()) : null;
    }
}
