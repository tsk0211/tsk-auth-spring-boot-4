package dev.tsk.payments.flow;

import dev.tsk.payments.model.Payment;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentStatus;
import dev.tsk.payments.service.CreatePaymentRequest;
import dev.tsk.payments.spi.PaymentEventType;
import dev.tsk.payments.spi.WebhookRequest;
import dev.tsk.payments.support.FakeProvider;
import dev.tsk.payments.support.PaymentsFixture;
import dev.tsk.payments.verify.WebhookRejectedException;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** One payment from creation to a verified webhook, and every way a webhook can be refused. */
class PaymentWebhookFlowTest {

    private final PaymentsFixture f = PaymentsFixture.single();
    private final FakeProvider gateway = f.provider(0);

    private Payment open(PaymentFlow flow) {
        return f.service.createPayment("user-1", new CreatePaymentRequest("credits", "5", 1, null, null, flow)).payment();
    }

    private Instant now() {
        return f.clock.instant();
    }

    private String status(Payment p) {
        return f.store.find(p.id()).orElseThrow().status().name();
    }

    @Test
    void amountComesFromTheResolverAndOrderIsLockedToItsProvider() {
        Payment p = open(PaymentFlow.CHECKOUT);
        assertThat(p.amount().amountMinor()).isEqualTo(500);
        assertThat(p.amount().currency()).isEqualTo("INR");
        assertThat(p.provider()).isEqualTo("fake");
        assertThat(p.providerOrderId()).isEqualTo("fake_order_1");
        assertThat(status(p)).isEqualTo("PENDING");
        assertThat(gateway.created.get(0).amount().amountMinor()).isEqualTo(500);
    }

    @Test
    void qrIsFixedAmountAndExpiresByQrExpiry() {
        Payment p = open(PaymentFlow.QR);
        assertThat(p.qrImageUrl()).contains("/qr/");
        assertThat(p.expiresAt()).isEqualTo(now().plus(Duration.ofMinutes(10)));
        assertThat(gateway.created.get(0).amount().amountMinor()).isEqualTo(500);
    }

    @Test
    void verifiedSuccessMarksPaidAndGrantsOnce() {
        Payment p = open(PaymentFlow.CHECKOUT);
        gateway.markPaidAtGateway(p.providerOrderId(), "pay_1", "INR", 500);
        WebhookRequest hook = gateway.webhook(PaymentEventType.SUCCEEDED, "evt_1", p.providerOrderId(), "pay_1", "INR", 500, now());

        assertThat(f.webhooks.handle("fake", hook)).isEqualTo("processed");
        assertThat(f.webhooks.handle("fake", hook)).isEqualTo("duplicate");

        Payment saved = f.store.find(p.id()).orElseThrow();
        assertThat(saved.status()).isEqualTo(PaymentStatus.PAID);
        assertThat(saved.granted()).isTrue();
        assertThat(saved.providerPaymentId()).isEqualTo("pay_1");
        assertThat(f.listener.calls).containsExactly("paid:" + p.id());
    }

    @Test
    void badSignatureIsRefused() {
        Payment p = open(PaymentFlow.CHECKOUT);
        WebhookRequest forged = FakeProvider.signedWith("wrong-secret", PaymentEventType.SUCCEEDED, "evt_1", p.providerOrderId(),
                "pay_1", "INR", 500, now());
        assertThatThrownBy(() -> f.webhooks.handle("fake", forged))
                .isInstanceOf(WebhookRejectedException.class).hasMessageContaining("bad_signature");
        assertThat(status(p)).isEqualTo("PENDING");
    }

    @Test
    void unknownProviderPathIsNotFound() {
        Payment p = open(PaymentFlow.CHECKOUT);
        WebhookRequest hook = gateway.webhook(PaymentEventType.SUCCEEDED, "evt_1", p.providerOrderId(), "pay_1", "INR", 500, now());
        assertThatThrownBy(() -> f.webhooks.handle("nobody", hook))
                .isInstanceOfSatisfying(WebhookRejectedException.class, e -> assertThat(e.status()).isEqualTo(404));
    }

    @Test
    void staleSignatureIsRefused() {
        Payment p = open(PaymentFlow.CHECKOUT);
        WebhookRequest old = gateway.webhook(PaymentEventType.SUCCEEDED, "evt_1", p.providerOrderId(), "pay_1", "INR", 500,
                now().minus(Duration.ofMinutes(30)));
        assertThatThrownBy(() -> f.webhooks.handle("fake", old))
                .isInstanceOf(WebhookRejectedException.class).hasMessageContaining("stale_signature");
    }

    @Test
    void successNotConfirmedByGatewayIsRetriedLater() {
        Payment p = open(PaymentFlow.CHECKOUT);
        WebhookRequest hook = gateway.webhook(PaymentEventType.SUCCEEDED, "evt_1", p.providerOrderId(), "pay_1", "INR", 500, now());
        assertThatThrownBy(() -> f.webhooks.handle("fake", hook))
                .isInstanceOfSatisfying(WebhookRejectedException.class, e -> assertThat(e.status()).isEqualTo(409));
        assertThat(status(p)).isEqualTo("PENDING");
        assertThat(f.listener.calls).isEmpty();
    }

    @Test
    void wrongAmountIsNeverGrantedAndWaitsForRefund() {
        Payment p = open(PaymentFlow.CHECKOUT);
        gateway.markPaidAtGateway(p.providerOrderId(), "pay_1", "INR", 1);
        WebhookRequest hook = gateway.webhook(PaymentEventType.SUCCEEDED, "evt_1", p.providerOrderId(), "pay_1", "INR", 1, now());
        f.webhooks.handle("fake", hook);
        assertThat(status(p)).isEqualTo("REFUND_DUE");
        assertThat(f.listener.calls).containsExactly("refundDue:" + p.id());
    }

    @Test
    void gatewayAmountMustMatchTooNotOnlyTheWebhook() {
        Payment p = open(PaymentFlow.CHECKOUT);
        gateway.markPaidAtGateway(p.providerOrderId(), "pay_1", "USD", 500);
        f.webhooks.handle("fake", gateway.webhook(PaymentEventType.SUCCEEDED, "evt_1", p.providerOrderId(), "pay_1", "INR", 500, now()));
        assertThat(status(p)).isEqualTo("REFUND_DUE");
    }

    @Test
    void paymentAfterExpiryIsFlaggedForRefund() {
        Payment p = open(PaymentFlow.QR);
        f.clock.advance(Duration.ofMinutes(11));
        gateway.markPaidAtGateway(p.providerOrderId(), "pay_1", "INR", 500);
        f.webhooks.handle("fake", gateway.webhook(PaymentEventType.SUCCEEDED, "evt_1", p.providerOrderId(), "pay_1", "INR", 500, now()));
        assertThat(status(p)).isEqualTo("REFUND_DUE");
        assertThat(f.listener.calls).containsExactly("refundDue:" + p.id());
    }

    @Test
    void webhookForAnOrderThisAppDidNotOpenChangesNothing() {
        open(PaymentFlow.CHECKOUT);
        String result = f.webhooks.handle("fake",
                gateway.webhook(PaymentEventType.SUCCEEDED, "evt_1", "someone_elses_order", "pay_1", "INR", 500, now()));
        assertThat(result).isEqualTo("unknown_order");
        assertThat(f.listener.calls).isEmpty();
    }

    @Test
    void fullRefundRevokesWhatWasGranted() {
        Payment p = open(PaymentFlow.CHECKOUT);
        gateway.markPaidAtGateway(p.providerOrderId(), "pay_1", "INR", 500);
        f.webhooks.handle("fake", gateway.webhook(PaymentEventType.SUCCEEDED, "evt_1", p.providerOrderId(), "pay_1", "INR", 500, now()));
        f.webhooks.handle("fake", gateway.webhook(PaymentEventType.REFUNDED, "evt_2", null, "pay_1", "INR", 500, now()));

        Payment saved = f.store.find(p.id()).orElseThrow();
        assertThat(saved.status()).isEqualTo(PaymentStatus.REFUNDED);
        assertThat(saved.granted()).isFalse();
        assertThat(f.listener.calls).containsExactly("paid:" + p.id(), "revoked:" + p.id());
    }

    @Test
    void chargebackRevokes() {
        Payment p = open(PaymentFlow.CHECKOUT);
        gateway.markPaidAtGateway(p.providerOrderId(), "pay_1", "INR", 500);
        f.webhooks.handle("fake", gateway.webhook(PaymentEventType.SUCCEEDED, "evt_1", p.providerOrderId(), "pay_1", "INR", 500, now()));
        f.webhooks.handle("fake", gateway.webhook(PaymentEventType.DISPUTED, "evt_2", null, "pay_1", "INR", 500, now()));
        assertThat(status(p)).isEqualTo("DISPUTED");
        assertThat(f.listener.calls).containsExactly("paid:" + p.id(), "revoked:" + p.id());
    }

    @Test
    void expiredAtGatewayClosesThePayment() {
        Payment p = open(PaymentFlow.QR);
        f.webhooks.handle("fake", gateway.webhook(PaymentEventType.EXPIRED, "evt_1", p.providerOrderId(), null, null, 0, now()));
        assertThat(status(p)).isEqualTo("EXPIRED");
        assertThat(f.listener.calls).containsExactly("closed:" + p.id());
    }

    @Test
    void ignoredEventsDoNothing() {
        open(PaymentFlow.CHECKOUT);
        String result = f.webhooks.handle("fake", gateway.webhook(PaymentEventType.IGNORED, "evt_1", null, null, null, 0, now()));
        assertThat(result).isEqualTo("event_not_used");
    }
}
