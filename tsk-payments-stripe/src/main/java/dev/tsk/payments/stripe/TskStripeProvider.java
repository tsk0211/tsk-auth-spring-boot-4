package dev.tsk.payments.stripe;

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
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Stripe. Both flows open a Checkout Session for exactly the payment's amount, carrying the tsk payment id as its
 * reference and an idempotency key. For QR, the front end draws the QR from the session's hosted URL. Stripe keeps a
 * session open for 30 minutes to 24 hours, so the requested expiry is kept inside that range.
 */
public class TskStripeProvider implements PaymentProvider {

    public static final String PROVIDER_ID = "stripe";
    static final Duration MIN_SESSION = Duration.ofMinutes(31);
    static final Duration MAX_SESSION = Duration.ofHours(23).plusMinutes(55);

    private final TskStripeProperties props;
    private final StripeClient client;
    private final StripeWebhookReader webhooks;
    private final Clock clock;

    public TskStripeProvider(TskStripeProperties props, StripeClient client, Clock clock) {
        this.props = props;
        this.client = client;
        this.webhooks = new StripeWebhookReader(client, props.getWebhookSecret());
        this.clock = clock;
    }

    @Override
    public String id() {
        return PROVIDER_ID;
    }

    @Override
    public Set<PaymentMethod> supportedMethods() {
        return props.getMethods().isEmpty() ? EnumSet.noneOf(PaymentMethod.class) : EnumSet.copyOf(props.getMethods());
    }

    @Override
    public boolean supports(PaymentFlow flow) {
        return flow == PaymentFlow.CHECKOUT || (flow == PaymentFlow.QR && props.isQrEnabled());
    }

    @Override
    public Set<String> currencies() {
        return props.getCurrencies().stream().map(c -> c.toUpperCase(Locale.ROOT)).collect(Collectors.toUnmodifiableSet());
    }

    @Override
    public void checkMode(PaymentMode mode) {
        String key = props.getApiKey();
        String tag = mode == PaymentMode.LIVE ? "_live_" : "_test_";
        if (key == null || !(key.startsWith("sk" + tag) || key.startsWith("rk" + tag))) {
            throw new IllegalStateException("tsk.payments.stripe.api-key is not a " + mode + " key, but tsk.payments.mode is "
                    + mode + ". Use the matching Stripe key.");
        }
    }

    @Override
    public ProviderOrder createOrder(ProviderOrderRequest request) {
        String successUrl = request.successUrl() != null ? request.successUrl() : props.getSuccessUrl();
        String cancelUrl = request.failureUrl() != null ? request.failureUrl() : props.getCancelUrl();
        if (successUrl == null || successUrl.isBlank()) throw new PaymentProviderException("stripe_success_url_required", false);
        Instant expiresAt = clamp(request.expiresAt());
        List<Map.Entry<String, String>> form = new ArrayList<>();
        form.add(Map.entry("mode", "payment"));
        form.add(Map.entry("client_reference_id", request.paymentId()));
        form.add(Map.entry("metadata[tsk_payment_id]", request.paymentId()));
        form.add(Map.entry("payment_intent_data[metadata][tsk_payment_id]", request.paymentId()));
        form.add(Map.entry("line_items[0][quantity]", "1"));
        form.add(Map.entry("line_items[0][price_data][currency]", request.amount().currency().toLowerCase(Locale.ROOT)));
        form.add(Map.entry("line_items[0][price_data][unit_amount]", Long.toString(request.amount().amountMinor())));
        form.add(Map.entry("line_items[0][price_data][product_data][name]",
                request.description() == null || request.description().isBlank() ? "Payment" : request.description()));
        form.add(Map.entry("success_url", successUrl));
        form.add(Map.entry("cancel_url", cancelUrl == null || cancelUrl.isBlank() ? successUrl : cancelUrl));
        form.add(Map.entry("expires_at", Long.toString(expiresAt.getEpochSecond())));
        for (int i = 0; i < props.getPaymentMethodTypes().size(); i++) {
            form.add(Map.entry("payment_method_types[" + i + "]", props.getPaymentMethodTypes().get(i)));
        }
        JsonNode session = client.create("/v1/checkout/sessions", form, "tsk-" + request.paymentId());
        String url = session.path("url").asText(null);
        JsonNode closes = session.path("expires_at");
        return new ProviderOrder(session.path("id").asText(null), url, null,
                closes.canConvertToLong() ? Instant.ofEpochSecond(closes.asLong()) : expiresAt, Map.of());
    }

    /** Expires the session. A refusal means it is already complete or expired, which is the state we want anyway. */
    @Override
    public void cancelOrder(String providerOrderId, PaymentFlow flow) {
        GatewayResponse response = client.postRaw("/v1/checkout/sessions/" + providerOrderId + "/expire");
        if (response.status() >= 500) throw new PaymentProviderException("stripe_" + response.status() + "_on_expire", true);
    }

    @Override
    public ProviderOrderStatus fetchOrder(String providerOrderId, PaymentFlow flow) {
        JsonNode session = client.get("/v1/checkout/sessions/" + providerOrderId + "?expand%5B%5D=payment_intent");
        if (!"paid".equals(session.path("payment_status").asText())) return ProviderOrderStatus.unpaid();
        JsonNode intent = session.path("payment_intent");
        String intentId = intent.isObject() ? intent.path("id").asText(null) : intent.asText(null);
        JsonNode created = intent.isObject() && intent.path("created").canConvertToLong() ? intent.path("created") : session.path("created");
        return new ProviderOrderStatus(true, intentId, session.path("currency").asText("").toUpperCase(Locale.ROOT),
                session.path("amount_total").asLong(),
                created.canConvertToLong() ? Instant.ofEpochSecond(created.asLong()) : clock.instant());
    }

    @Override
    public PaymentEvent parseWebhook(WebhookRequest request) {
        return webhooks.read(request);
    }

    private Instant clamp(Instant requested) {
        Instant now = clock.instant();
        Instant min = now.plus(MIN_SESSION);
        Instant max = now.plus(MAX_SESSION);
        if (requested == null || requested.isBefore(min)) return min;
        return requested.isAfter(max) ? max : requested;
    }
}
