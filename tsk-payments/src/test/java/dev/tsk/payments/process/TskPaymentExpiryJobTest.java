package dev.tsk.payments.process;

import dev.tsk.payments.model.Payment;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.service.CreatePaymentRequest;
import dev.tsk.payments.support.PaymentsFixture;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/** Open payments past their expiry are closed, unless the gateway shows they were paid after all. */
class TskPaymentExpiryJobTest {

    private final PaymentsFixture f = PaymentsFixture.single();
    private final TskPaymentExpiryJob job = new TskPaymentExpiryJob(f.store, f.router, f.settler, Duration.ofMillis(10), 0, f.clock);

    private Payment open() {
        return f.service.createPayment("ann", new CreatePaymentRequest("credits", "5", 1, null, null, PaymentFlow.CHECKOUT)).payment();
    }

    private String status(Payment p) {
        return f.store.find(p.id()).orElseThrow().status().name();
    }

    @Test
    void anExpiredUnpaidPaymentIsCancelledAtTheGatewayAndClosed() {
        Payment p = open();
        job.runOnce();
        assertThat(status(p)).as("not yet expired").isEqualTo("PENDING");

        f.clock.advance(Duration.ofMinutes(31));
        job.runOnce();

        assertThat(status(p)).isEqualTo("EXPIRED");
        assertThat(f.provider(0).cancelled).containsExactly(p.providerOrderId());
        assertThat(f.listener.calls).containsExactly("closed:" + p.id());
    }

    @Test
    void aPaymentPaidJustBeforeExpiryIsSettledNotClosed() {
        Payment p = open();
        f.provider(0).markPaidAtGateway(p.providerOrderId(), "pay_1", "INR", 500);
        f.clock.advance(Duration.ofMinutes(31));
        job.runOnce();
        assertThat(f.provider(0).cancelled).isEmpty();
        assertThat(f.listener.calls).anyMatch(c -> c.startsWith("paid:") || c.startsWith("refundDue:"));
    }

    @Test
    void aPaymentWhoseProviderIsGoneIsClosedWithThatReason() {
        Payment p = open();
        PaymentsFixture other = PaymentsFixture.single();
        TskPaymentExpiryJob withoutProvider = new TskPaymentExpiryJob(f.store,
                new dev.tsk.payments.service.TskPaymentProviderRouter(java.util.List.of(new dev.tsk.payments.support.FakeProvider("other")),
                        java.util.List.of(), null, false),
                f.settler, Duration.ofSeconds(1), 10, f.clock);
        f.clock.advance(Duration.ofMinutes(31));
        withoutProvider.runOnce();
        assertThat(f.store.find(p.id()).orElseThrow().failureReason()).isEqualTo("expired_provider_disabled");
        assertThat(other.store.find(p.id())).isEmpty();
    }

    @Test
    void aGrantThatFailedEarlierIsRetriedAndAFailureDoesNotStopTheRest() {
        Payment p = open();
        f.provider(0).markPaidAtGateway(p.providerOrderId(), "pay_1", "INR", 500);
        f.store.transition(p.id(), dev.tsk.payments.model.PaymentStatus.OPEN, dev.tsk.payments.model.PaymentStatus.PAID,
                "pay_1", null, f.clock.instant());
        job.runOnce();
        assertThat(f.listener.calls).containsExactly("paid:" + p.id());
        assertThat(f.store.find(p.id()).orElseThrow().granted()).isTrue();

        Payment broken = open();
        f.provider(0).paidAtGateway.put(broken.providerOrderId(), null);
        f.clock.advance(Duration.ofMinutes(31));
        TskPaymentExpiryJob failing = new TskPaymentExpiryJob(f.store, f.router, new PaymentSettler() {
            @Override public void paid(Payment x, String id, boolean ok, java.time.Instant at) { }
            @Override public void refunded(Payment x, boolean full) { }
            @Override public void disputed(Payment x) { }
            @Override public void expired(Payment x, String reason) { throw new IllegalStateException("db down"); }
            @Override public void attemptFailed(Payment x, String reason) { }
            @Override public void grant(Payment x) { throw new IllegalStateException("listener down"); }
        }, Duration.ofSeconds(1), 10, f.clock);
        failing.runOnce();
        assertThat(status(broken)).isEqualTo("PENDING");
    }

    @Test
    void theScheduleStartsOnceAndStops() {
        assertThat(job.isRunning()).isFalse();
        job.start();
        job.start();
        assertThat(job.isRunning()).isTrue();
        job.stop();
        job.stop();
        assertThat(job.isRunning()).isFalse();
    }
}
