package dev.tsk.payments.stripe;

import com.fasterxml.jackson.databind.JsonNode;
import dev.tsk.payments.spi.PaymentEvent;
import dev.tsk.payments.spi.PaymentEventType;
import dev.tsk.payments.spi.WebhookRequest;
import dev.tsk.payments.spi.WebhookSignatureException;
import dev.tsk.payments.spi.http.WebhookSignatures;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Checks a Stripe webhook's {@code Stripe-Signature} ({@code t=...,v1=...}: HMAC-SHA256 of {@code t.body} with the
 * endpoint secret) and only then reads it. The signed time {@code t} is returned as {@code signedAt}, so stale or replayed
 * deliveries are refused by the tolerance window as well as by the event id.
 */
class StripeWebhookReader {

    private final StripeClient client;
    private final String webhookSecret;

    StripeWebhookReader(StripeClient client, String webhookSecret) {
        this.client = client;
        this.webhookSecret = webhookSecret;
    }

    PaymentEvent read(WebhookRequest request) {
        Instant signedAt = verify(request.header("stripe-signature"), request.body());
        JsonNode root = client.parse(request.body());
        String eventId = text(root, "id");
        String type = root.path("type").asText("");
        JsonNode object = root.path("data").path("object");
        Instant occurredAt = root.path("created").canConvertToLong() ? Instant.ofEpochSecond(root.path("created").asLong()) : null;
        return switch (type) {
            case "checkout.session.completed" -> "paid".equals(object.path("payment_status").asText())
                    ? session(eventId, PaymentEventType.SUCCEEDED, object, occurredAt, signedAt, type)
                    : PaymentEvent.ignored(eventId, type + "_unpaid");
            case "checkout.session.async_payment_succeeded" ->
                    session(eventId, PaymentEventType.SUCCEEDED, object, occurredAt, signedAt, type);
            case "checkout.session.async_payment_failed" ->
                    session(eventId, PaymentEventType.FAILED, object, occurredAt, signedAt, type);
            case "checkout.session.expired" -> session(eventId, PaymentEventType.EXPIRED, object, occurredAt, signedAt, type);
            case "charge.refunded" -> new PaymentEvent(eventId, PaymentEventType.REFUNDED, null, text(object, "payment_intent"),
                    currency(object), object.path("amount_refunded").asLong(), object.path("refunded").asBoolean(false),
                    occurredAt, signedAt, type);
            case "charge.dispute.created" -> new PaymentEvent(eventId, PaymentEventType.DISPUTED, null,
                    text(object, "payment_intent"), currency(object), object.path("amount").asLong(), false, occurredAt, signedAt, type);
            default -> new PaymentEvent(eventId, PaymentEventType.IGNORED, null, null, null, 0, false, occurredAt, signedAt, type);
        };
    }

    /** Checks the {@code Stripe-Signature} header over the raw body and returns the signed time. */
    Instant verify(String header, String body) {
        if (header == null || header.isBlank()) throw new WebhookSignatureException("missing_signature");
        String timestamp = null;
        List<String> signatures = new ArrayList<>();
        for (String part : header.split(",")) {
            String[] kv = part.trim().split("=", 2);
            if (kv.length != 2) continue;
            if ("t".equals(kv[0])) timestamp = kv[1];
            else if ("v1".equals(kv[0])) signatures.add(kv[1]);
        }
        if (timestamp == null || signatures.isEmpty()) throw new WebhookSignatureException("malformed_signature");
        long seconds;
        try {
            seconds = Long.parseLong(timestamp);
        } catch (NumberFormatException e) {
            throw new WebhookSignatureException("malformed_signature");
        }
        String expected = WebhookSignatures.hmacSha256Hex(webhookSecret, timestamp + "." + body);
        if (signatures.stream().noneMatch(s -> WebhookSignatures.sameHex(expected, s))) {
            throw new WebhookSignatureException("signature_mismatch");
        }
        return Instant.ofEpochSecond(seconds);
    }

    private static PaymentEvent session(String eventId, PaymentEventType type, JsonNode session, Instant at, Instant signedAt,
                                        String detail) {
        return new PaymentEvent(eventId, type, text(session, "id"), text(session, "payment_intent"), currency(session),
                session.path("amount_total").asLong(), false, at, signedAt, detail);
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.path(field);
        return value.isTextual() && !value.asText().isBlank() ? value.asText() : null;
    }

    private static String currency(JsonNode node) {
        String value = text(node, "currency");
        return value == null ? null : value.toUpperCase(Locale.ROOT);
    }
}
