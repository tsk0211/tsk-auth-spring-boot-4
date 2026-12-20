package dev.tsk.payments.process;

import dev.tsk.payments.model.Payment;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentStatus;
import dev.tsk.payments.service.CreatePaymentRequest;
import dev.tsk.payments.support.PaymentsFixture;
import dev.tsk.payments.support.RecordingListener;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** What happens to the item when money arrives wrong, late, back again, or under dispute. */
class TskPaymentSettlerTest {

    private final PaymentsFixture f = PaymentsFixture.single();
    private final RecordingListener listener = f.listener;

    private Payment open() {
        return f.service.createPayment("ann", new CreatePaymentRequest("credits", "5", 1, null, null, PaymentFlow.CHECKOUT)).payment();
    }

    private Payment fresh(Payment p) {
        return f.store.find(p.id()).orElseThrow();
    }

    private Payment paid() {
        Payment p = open();
        f.settler.paid(p, "pay_1", true, f.clock.instant());
        return fresh(p);
    }

    private TskPaymentSettler settler(boolean revokeOnPartial, boolean revokeOnDispute) {
        return new TskPaymentSettler(f.store, new TskPaymentEventPublisher(List.of(listener), e -> { }),
                revokeOnPartial, revokeOnDispute, f.clock);
    }

    @Test
    void aWrongAmountIsFlaggedForRefundAndNothingIsGranted() {
        Payment p = open();
        f.settler.paid(p, "pay_1", false, f.clock.instant());
        assertThat(fresh(p).status()).isEqualTo(PaymentStatus.REFUND_DUE);
        assertThat(listener.calls).containsExactly("refundDue:" + p.id());
    }

    @Test
    void moneyAfterThePaymentClosedIsFlaggedForRefund() {
        Payment p = open();
        f.clock.advance(Duration.ofMinutes(31));
        f.settler.expired(p, "expired");
        f.settler.paid(fresh(p), "pay_late", true, f.clock.instant());
        assertThat(fresh(p).status()).isEqualTo(PaymentStatus.REFUND_DUE);
        assertThat(listener.calls).containsExactly("closed:" + p.id(), "refundDue:" + p.id());
    }

    @Test
    void aSecondSuccessForAPaidPaymentGrantsNothingTwice() {
        Payment p = paid();
        f.settler.paid(p, "pay_1", true, f.clock.instant());
        f.settler.paid(p, "pay_1", false, f.clock.instant());
        assertThat(listener.calls).containsExactly("paid:" + p.id());
        assertThat(fresh(p).status()).isEqualTo(PaymentStatus.PAID);
    }

    @Test
    void aFullRefundTakesTheItemBackAndAPartialOneOnlyWhenConfigured() {
        Payment p = paid();
        settler(false, true).refunded(p, false);
        assertThat(fresh(p).status()).as("partial refund kept").isEqualTo(PaymentStatus.PAID);

        settler(true, true).refunded(fresh(p), false);
        assertThat(fresh(p).status()).isEqualTo(PaymentStatus.REFUNDED);
        assertThat(fresh(p).failureReason()).isEqualTo("partly_refunded");
        assertThat(listener.calls).containsExactly("paid:" + p.id(), "revoked:" + p.id());

        f.settler.refunded(fresh(p), true);
        assertThat(listener.calls).as("a refunded payment is not revoked twice").hasSize(2);
    }

    @Test
    void aFlaggedRefundIsClosedWhenTheMoneyGoesBack() {
        Payment p = open();
        f.settler.paid(p, "pay_1", false, f.clock.instant());
        f.settler.refunded(fresh(p), true);
        assertThat(fresh(p).status()).isEqualTo(PaymentStatus.REFUNDED);
        f.settler.refunded(open(), true);
    }

    @Test
    void aChargebackRevokesOnlyWhenConfigured() {
        Payment kept = paid();
        settler(false, false).disputed(kept);
        assertThat(fresh(kept).status()).isEqualTo(PaymentStatus.DISPUTED);
        assertThat(fresh(kept).granted()).isTrue();

        Payment revoked = paid();
        settler(false, true).disputed(revoked);
        assertThat(fresh(revoked).granted()).isFalse();
        assertThat(listener.calls).contains("revoked:" + revoked.id());
    }

    @Test
    void aFailedAttemptIsNotedOnlyWhileTheOrderIsOpen() {
        Payment p = open();
        f.settler.attemptFailed(p, null);
        assertThat(fresh(p).failureReason()).isEqualTo("attempt_failed");
        f.settler.attemptFailed(fresh(p), "card_declined");
        assertThat(fresh(p).failureReason()).isEqualTo("card_declined");
        Payment done = paid();
        f.settler.attemptFailed(done, "late");
        assertThat(fresh(done).failureReason()).isNull();
    }
}
