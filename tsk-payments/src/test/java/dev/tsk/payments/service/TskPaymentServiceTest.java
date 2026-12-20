package dev.tsk.payments.service;

import dev.tsk.payments.model.Payment;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.model.PaymentStatus;
import dev.tsk.payments.spi.PaymentProviderException;
import dev.tsk.payments.support.FakeProvider;
import dev.tsk.payments.support.PaymentsFixture;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.List;
import java.util.NoSuchElementException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskPaymentServiceTest {

    private static CreatePaymentRequest credits(String pack, Integer qty, String currency) {
        return new CreatePaymentRequest("credits", pack, qty, currency, null, PaymentFlow.CHECKOUT);
    }

    @Test
    void quantityMultipliesTheServerPriceWithinTheLimit() {
        PaymentsFixture f = PaymentsFixture.single();
        Payment p = f.service.createPayment("u", credits("10", 3, "USD")).payment();
        assertThat(p.amount().amountMinor()).isEqualTo(3000);
        assertThat(p.amount().currency()).isEqualTo("USD");
        assertThatThrownBy(() -> f.service.createPayment("u", credits("10", 4, null)))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("quantity_out_of_range");
    }

    @Test
    void unknownItemOrCurrencyIsRefused() {
        PaymentsFixture f = PaymentsFixture.single();
        assertThatThrownBy(() -> f.service.createPayment("u", credits("abc", 1, null))).isInstanceOf(NoSuchElementException.class);
        assertThatThrownBy(() -> f.service.createPayment("u", credits("5", 1, "EUR"))).isInstanceOf(NoSuchElementException.class);
    }

    @Test
    void buyerIsRequired() {
        PaymentsFixture f = PaymentsFixture.single();
        assertThatThrownBy(() -> f.service.createPayment(" ", credits("5", 1, null)))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("buyer_required");
    }

    @Test
    void openPaymentsPerBuyerAreLimited() {
        PaymentsFixture f = new PaymentsFixture(List.of(new FakeProvider("fake")), List.of(), null, false, 2);
        f.service.createPayment("u", credits("5", 1, null));
        f.service.createPayment("u", credits("5", 1, null));
        assertThatThrownBy(() -> f.service.createPayment("u", credits("5", 1, null)))
                .isInstanceOf(IllegalStateException.class).hasMessage("too_many_open_payments");
        f.service.createPayment("someone-else", credits("5", 1, null));
    }

    @Test
    void failoverClosesTheRefusedPaymentAndOpensOnTheNextGateway() {
        FakeProvider first = new FakeProvider("first");
        FakeProvider second = new FakeProvider("second");
        first.failCreate = new PaymentProviderException("refused", false);
        PaymentsFixture f = new PaymentsFixture(List.of(first, second),
                List.of(new TskPaymentProviderRouter.Rule("INR", null, null, "first")), "second", true, 5);

        Payment p = f.service.createPayment("u", credits("5", 1, null)).payment();

        assertThat(p.provider()).isEqualTo("second");
        assertThat(f.store.forBuyer("u", 10)).extracting(Payment::status)
                .containsExactlyInAnyOrder(PaymentStatus.PENDING, PaymentStatus.FAILED);
    }

    @Test
    void anUnknownGatewayOutcomeNeverFailsOver() {
        FakeProvider first = new FakeProvider("first");
        FakeProvider second = new FakeProvider("second");
        first.failCreate = new PaymentProviderException("timeout", true);
        PaymentsFixture f = new PaymentsFixture(List.of(first, second),
                List.of(new TskPaymentProviderRouter.Rule("INR", null, null, "first"),
                        new TskPaymentProviderRouter.Rule("INR", null, null, "second")), null, true, 5);

        assertThatThrownBy(() -> f.service.createPayment("u", credits("5", 1, null))).isInstanceOf(PaymentProviderException.class);
        assertThat(second.created).isEmpty();
        assertThat(f.store.forBuyer("u", 10)).extracting(Payment::failureReason).containsExactly("provider_outcome_unknown");
    }

    @Test
    void offeredMethodsAreWhatTheProviderSupports() {
        PaymentsFixture f = new PaymentsFixture(List.of(new FakeProvider("fake", EnumSet.of(PaymentMethod.UPI, PaymentMethod.CARD))),
                List.of(), null, false, 5);
        Payment p = f.service.createPayment("u", credits("5", 1, null)).payment();
        assertThat(p.methods()).containsExactlyInAnyOrder(PaymentMethod.UPI, PaymentMethod.CARD);
        assertThatThrownBy(() -> f.service.createPayment("u",
                new CreatePaymentRequest("credits", "5", 1, null, PaymentMethod.EMI, PaymentFlow.CHECKOUT)))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("no_payment_method");
    }

    @Test
    void buyerCanSeeAndCancelOnlyTheirOwnPayment() {
        PaymentsFixture f = PaymentsFixture.single();
        Payment p = f.service.createPayment("u", credits("5", 1, null)).payment();
        assertThat(f.service.getStatus(p.id(), "intruder")).isEmpty();
        assertThat(f.service.cancel(p.id(), "intruder")).isEmpty();

        assertThat(f.service.cancel(p.id(), "u")).get().extracting(Payment::status).isEqualTo(PaymentStatus.CANCELLED);
        assertThat(f.provider(0).cancelled).containsExactly(p.providerOrderId());
        assertThat(f.listener.calls).containsExactly("closed:" + p.id());
    }
}
