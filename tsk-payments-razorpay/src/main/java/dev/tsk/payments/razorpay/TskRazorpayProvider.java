package dev.tsk.payments.razorpay;

import com.fasterxml.jackson.databind.JsonNode;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.model.PaymentMode;
import dev.tsk.payments.spi.PaymentEvent;
import dev.tsk.payments.spi.PaymentProvider;
import dev.tsk.payments.spi.PaymentProviderException;
import dev.tsk.payments.spi.ProviderOrder;
import dev.tsk.payments.spi.ProviderOrderRequest;
import dev.tsk.payments.spi.ProviderOrderStatus;
import dev.tsk.payments.spi.WebhookRequest;
import dev.tsk.payments.spi.http.GatewayResponse;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Razorpay. Checkout opens a Payment Link (it can expire and be cancelled, unlike a bare order) limited to the payment's
 * methods; QR opens a single-use, fixed-amount UPI QR code that closes at the payment's expiry. Both carry the tsk payment
 * id as their reference, and both are checked server to server before a payment counts as paid.
 */
public class TskRazorpayProvider implements PaymentProvider {

    public static final String PROVIDER_ID = "razorpay";
    /** Razorpay refuses a Payment Link that expires sooner than 15 minutes from now. */
    static final Duration MIN_LINK_LIFETIME = Duration.ofMinutes(16);
    /** Razorpay refuses a QR code that closes sooner than 2 minutes from now. */
    static final Duration MIN_QR_LIFETIME = Duration.ofMinutes(3);

    private static final Map<PaymentMethod, String> METHOD_KEYS = Map.of(PaymentMethod.UPI, "upi", PaymentMethod.CARD, "card",
            PaymentMethod.NET_BANKING, "netbanking", PaymentMethod.WALLET, "wallet", PaymentMethod.EMI, "emi",
            PaymentMethod.PAY_LATER, "paylater");

    private final TskRazorpayProperties props;
    private final RazorpayClient client;
    private final RazorpayWebhookReader webhooks;
    private final Clock clock;

    public TskRazorpayProvider(TskRazorpayProperties props, RazorpayClient client, Clock clock) {
        this.props = props;
        this.client = client;
        this.webhooks = new RazorpayWebhookReader(client, props.getWebhookSecret());
        this.clock = clock;
    }

    @Override
    public String id() {
        return PROVIDER_ID;
    }

    @Override
    public Set<PaymentMethod> supportedMethods() {
        Set<PaymentMethod> methods = EnumSet.noneOf(PaymentMethod.class);
        props.getMethods().stream().filter(METHOD_KEYS::containsKey).forEach(methods::add);
        return methods;
    }

    @Override
    public boolean supports(PaymentFlow flow) {
        return flow == PaymentFlow.CHECKOUT || (flow == PaymentFlow.QR && props.isQrEnabled());
    }

    @Override
    public Set<String> currencies() {
        return props.getCurrencies().stream().map(c -> c.toUpperCase(Locale.ROOT))
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
    }

    @Override
    public void checkMode(PaymentMode mode) {
        String prefix = mode == PaymentMode.LIVE ? "rzp_live_" : "rzp_test_";
        if (props.getKeyId() == null || !props.getKeyId().startsWith(prefix)) {
            throw new IllegalStateException("tsk.payments.razorpay.key-id is not a " + mode + " key, but tsk.payments.mode is "
                    + mode + ". Use the matching Razorpay keys.");
        }
    }

    @Override
    public ProviderOrder createOrder(ProviderOrderRequest request) {
        return request.flow() == PaymentFlow.QR ? createQr(request) : createLink(request);
    }

    private ProviderOrder createLink(ProviderOrderRequest request) {
        Instant expiresAt = atLeast(request.expiresAt(), MIN_LINK_LIFETIME);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("amount", request.amount().amountMinor());
        body.put("currency", request.amount().currency());
        body.put("accept_partial", false);
        body.put("expire_by", expiresAt.getEpochSecond());
        body.put("reference_id", request.paymentId());
        body.put("description", request.description());
        body.put("notify", Map.of("sms", false, "email", false));
        body.put("reminder_enable", false);
        body.put("notes", Map.of("tsk_payment_id", request.paymentId()));
        if (request.successUrl() != null) {
            body.put("callback_url", request.successUrl());
            body.put("callback_method", "get");
        }
        body.put("options", Map.of("checkout", Map.of("method", methodSwitches(request.methods()))));
        JsonNode link = client.post("/v1/payment_links", body);
        return new ProviderOrder(link.path("id").asText(null), link.path("short_url").asText(null), null,
                epochOr(link.path("expire_by"), expiresAt), Map.of("keyId", props.getKeyId()));
    }

    private ProviderOrder createQr(ProviderOrderRequest request) {
        if (!"INR".equals(request.amount().currency())) throw new PaymentProviderException("razorpay_qr_inr_only", false);
        Instant closeBy = atLeast(request.expiresAt(), MIN_QR_LIFETIME);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("type", "upi_qr");
        body.put("name", truncate(request.description(), 40));
        body.put("usage", "single_use");
        body.put("fixed_amount", true);
        body.put("payment_amount", request.amount().amountMinor());
        body.put("description", request.description());
        body.put("close_by", closeBy.getEpochSecond());
        body.put("notes", Map.of("tsk_payment_id", request.paymentId()));
        JsonNode qr = client.post("/v1/payments/qr_codes", body);
        return new ProviderOrder(qr.path("id").asText(null), null, qr.path("image_url").asText(null),
                epochOr(qr.path("close_by"), closeBy), Map.of("keyId", props.getKeyId()));
    }

    /** Closes the link or QR. A refusal means it is already paid, closed or expired, which is the state we want anyway. */
    @Override
    public void cancelOrder(String providerOrderId, PaymentFlow flow) {
        String path = flow == PaymentFlow.QR ? "/v1/payments/qr_codes/" + providerOrderId + "/close"
                : "/v1/payment_links/" + providerOrderId + "/cancel";
        GatewayResponse response = client.postRaw(path, null);
        if (response.status() >= 500) throw new PaymentProviderException("razorpay_" + response.status() + "_on_close", true);
    }

    @Override
    public ProviderOrderStatus fetchOrder(String providerOrderId, PaymentFlow flow) {
        JsonNode captured = flow == PaymentFlow.QR
                ? firstCaptured(client.get("/v1/payments/qr_codes/" + providerOrderId + "/payments").path("items"), "id")
                : linkPayment(providerOrderId);
        if (captured == null) return ProviderOrderStatus.unpaid();
        JsonNode created = captured.path("created_at");
        return new ProviderOrderStatus(true, captured.path("id").asText(captured.path("payment_id").asText(null)),
                captured.path("currency").asText("").toUpperCase(Locale.ROOT), captured.path("amount").asLong(),
                created.canConvertToLong() ? Instant.ofEpochSecond(created.asLong()) : clock.instant());
    }

    /** A Payment Link counts as paid only in status {@code paid} with a captured payment; its currency is the link's. */
    private JsonNode linkPayment(String linkId) {
        JsonNode link = client.get("/v1/payment_links/" + linkId);
        if (!"paid".equals(link.path("status").asText())) return null;
        JsonNode payment = firstCaptured(link.path("payments"), "payment_id");
        if (payment == null) return null;
        ((com.fasterxml.jackson.databind.node.ObjectNode) payment).put("currency", link.path("currency").asText(""));
        return payment;
    }

    private static JsonNode firstCaptured(JsonNode items, String idField) {
        if (items == null || !items.isArray()) return null;
        for (JsonNode item : items) {
            if ("captured".equals(item.path("status").asText()) && item.hasNonNull(idField)) return item.deepCopy();
        }
        return null;
    }

    @Override
    public PaymentEvent parseWebhook(WebhookRequest request) {
        return webhooks.read(request);
    }

    private Map<String, String> methodSwitches(Set<PaymentMethod> methods) {
        Map<String, String> switches = new LinkedHashMap<>();
        METHOD_KEYS.forEach((method, key) -> switches.put(key, methods.contains(method) ? "1" : "0"));
        return switches;
    }

    private Instant atLeast(Instant requested, Duration minimum) {
        Instant floor = clock.instant().plus(minimum);
        return requested == null || requested.isBefore(floor) ? floor : requested;
    }

    private static Instant epochOr(JsonNode node, Instant fallback) {
        return node.canConvertToLong() && node.asLong() > 0 ? Instant.ofEpochSecond(node.asLong()) : fallback;
    }

    private static String truncate(String value, int max) {
        if (value == null || value.isBlank()) return "Payment";
        return value.length() <= max ? value : value.substring(0, max);
    }
}
