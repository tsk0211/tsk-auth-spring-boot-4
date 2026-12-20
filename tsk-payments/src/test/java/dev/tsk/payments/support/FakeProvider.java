package dev.tsk.payments.support;

import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.model.PaymentMode;
import dev.tsk.payments.spi.PaymentEvent;
import dev.tsk.payments.spi.PaymentEventType;
import dev.tsk.payments.spi.PaymentProvider;
import dev.tsk.payments.spi.PaymentProviderException;
import dev.tsk.payments.spi.ProviderOrder;
import dev.tsk.payments.spi.ProviderOrderRequest;
import dev.tsk.payments.spi.ProviderOrderStatus;
import dev.tsk.payments.spi.WebhookRequest;
import dev.tsk.payments.spi.WebhookSignatureException;
import dev.tsk.payments.spi.http.WebhookSignatures;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A gateway for tests. Webhook body is {@code type|eventId|orderId|paymentId|currency|amount|signedAtEpoch}, signed with
 * HMAC-SHA256 of the body in header {@code x-sig}. {@link #paidAtGateway} is what {@link #fetchOrder} reports.
 */
public class FakeProvider implements PaymentProvider {

    public final String id;
    public final String secret;
    public final Set<PaymentMethod> methods;
    public final List<ProviderOrderRequest> created = new ArrayList<>();
    public final List<String> cancelled = new ArrayList<>();
    public final Map<String, ProviderOrderStatus> paidAtGateway = new HashMap<>();
    public PaymentProviderException failCreate;
    public boolean qr = true;
    private int counter;

    public FakeProvider(String id) {
        this(id, EnumSet.allOf(PaymentMethod.class));
    }

    public FakeProvider(String id, Set<PaymentMethod> methods) {
        this.id = id;
        this.secret = id + "-secret";
        this.methods = methods;
    }

    @Override public String id() { return id; }
    @Override public Set<PaymentMethod> supportedMethods() { return methods; }
    @Override public boolean supports(PaymentFlow flow) { return flow == PaymentFlow.CHECKOUT || qr; }
    @Override public void checkMode(PaymentMode mode) { }

    @Override
    public ProviderOrder createOrder(ProviderOrderRequest request) {
        if (failCreate != null) throw failCreate;
        created.add(request);
        String orderId = id + "_order_" + (++counter);
        return new ProviderOrder(orderId, "https://pay.example/" + orderId,
                request.flow() == PaymentFlow.QR ? "https://pay.example/qr/" + orderId : null, request.expiresAt(),
                Map.of("publicKey", id + "_pk"));
    }

    @Override
    public void cancelOrder(String providerOrderId, PaymentFlow flow) {
        cancelled.add(providerOrderId);
    }

    @Override
    public ProviderOrderStatus fetchOrder(String providerOrderId, PaymentFlow flow) {
        return paidAtGateway.getOrDefault(providerOrderId, ProviderOrderStatus.unpaid());
    }

    public void markPaidAtGateway(String orderId, String paymentId, String currency, long amount) {
        paidAtGateway.put(orderId, new ProviderOrderStatus(true, paymentId, currency, amount, Instant.now()));
    }

    @Override
    public PaymentEvent parseWebhook(WebhookRequest request) {
        if (!WebhookSignatures.sameHex(WebhookSignatures.hmacSha256Hex(secret, request.body()), request.header("x-sig") == null ? "" : request.header("x-sig"))) {
            throw new WebhookSignatureException("signature_mismatch");
        }
        String[] p = request.body().split("\\|", -1);
        PaymentEventType type = PaymentEventType.valueOf(p[0]);
        Instant signedAt = p[6].isEmpty() ? null : Instant.ofEpochSecond(Long.parseLong(p[6]));
        return new PaymentEvent(p[1], type, blank(p[2]), blank(p[3]), blank(p[4]), p[5].isEmpty() ? 0 : Long.parseLong(p[5]),
                type == PaymentEventType.REFUNDED, signedAt, signedAt, type.name());
    }

    /** A signed webhook for this provider. */
    public WebhookRequest webhook(PaymentEventType type, String eventId, String orderId, String paymentId, String currency,
                                  long amount, Instant signedAt) {
        return signedWith(secret, type, eventId, orderId, paymentId, currency, amount, signedAt);
    }

    public static WebhookRequest signedWith(String secret, PaymentEventType type, String eventId, String orderId, String paymentId,
                                            String currency, long amount, Instant signedAt) {
        String body = String.join("|", type.name(), eventId, n(orderId), n(paymentId), n(currency), String.valueOf(amount),
                signedAt == null ? "" : String.valueOf(signedAt.getEpochSecond()));
        return new WebhookRequest(body, Map.of("X-Sig", WebhookSignatures.hmacSha256Hex(secret, body)));
    }

    private static String n(String v) { return v == null ? "" : v; }
    private static String blank(String v) { return v == null || v.isEmpty() ? null : v; }
}
