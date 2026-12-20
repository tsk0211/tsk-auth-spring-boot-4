package dev.tsk.payments.service;

import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.spi.PaymentProvider;
import dev.tsk.payments.support.FakeProvider;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.NoSuchElementException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskPaymentProviderRouterTest {

    private final FakeProvider razorpay = new FakeProvider("razorpay");
    private final FakeProvider stripe = new FakeProvider("stripe");

    private static List<String> ids(List<PaymentProvider> providers) {
        return providers.stream().map(PaymentProvider::id).toList();
    }

    @Test
    void rulesPickByCurrencyAndMethodThenTheDefault() {
        TskPaymentProviderRouter router = new TskPaymentProviderRouter(List.of(razorpay, stripe),
                List.of(new TskPaymentProviderRouter.Rule("INR", null, null, "razorpay"),
                        new TskPaymentProviderRouter.Rule("*", PaymentMethod.CARD, null, "stripe")), "stripe", false);

        assertThat(ids(router.route("INR", PaymentMethod.UPI, PaymentFlow.QR))).containsExactly("razorpay");
        assertThat(ids(router.route("USD", PaymentMethod.CARD, PaymentFlow.CHECKOUT))).containsExactly("stripe");
        assertThat(ids(router.route("EUR", null, PaymentFlow.CHECKOUT))).containsExactly("stripe");
    }

    @Test
    void failoverListsEveryMatchInOrderOnce() {
        TskPaymentProviderRouter router = new TskPaymentProviderRouter(List.of(razorpay, stripe),
                List.of(new TskPaymentProviderRouter.Rule("INR", null, null, "razorpay")), "stripe", true);
        assertThat(ids(router.route("INR", null, PaymentFlow.CHECKOUT))).containsExactly("razorpay", "stripe");
    }

    @Test
    void aProviderThatCannotDoTheFlowIsSkipped() {
        razorpay.qr = false;
        TskPaymentProviderRouter router = new TskPaymentProviderRouter(List.of(razorpay), List.of(), null, false);
        assertThatThrownBy(() -> router.route("INR", null, PaymentFlow.QR)).isInstanceOf(NoSuchElementException.class);
    }

    @Test
    void misconfigurationFailsAtStartup() {
        assertThatThrownBy(() -> new TskPaymentProviderRouter(List.of(), List.of(), null, false))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new TskPaymentProviderRouter(List.of(razorpay, stripe), List.of(), null, false))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("default-provider");
        assertThatThrownBy(() -> new TskPaymentProviderRouter(List.of(razorpay), List.of(), "paypal", false))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("paypal");
        assertThatThrownBy(() -> new TskPaymentProviderRouter(List.of(razorpay, new FakeProvider("razorpay")), List.of(), null, false))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("two providers");
    }

    @Test
    void providerLookupIsExact() {
        TskPaymentProviderRouter router = new TskPaymentProviderRouter(List.of(razorpay), List.of(), null, false);
        assertThat(router.provider("razorpay")).containsSame(razorpay);
        assertThat(router.provider("Razorpay")).isEmpty();
        assertThat(router.provider(null)).isEmpty();
        assertThat(router.enabledIds()).containsExactly("razorpay");
    }
}
