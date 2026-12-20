package dev.tsk.auth.subscription.payments;

import dev.tsk.auth.core.model.BillingInterval;
import dev.tsk.auth.core.model.PlanPrice;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.subscription.renewal.BillingGateway;
import dev.tsk.auth.subscription.renewal.RenewalNotice;
import dev.tsk.auth.subscription.support.Plans;
import dev.tsk.payments.recurring.RecurringCheckout;
import dev.tsk.payments.recurring.RecurringEvent;
import dev.tsk.payments.recurring.RecurringPlan;
import dev.tsk.payments.recurring.RecurringProvider;
import dev.tsk.payments.recurring.RecurringProviders;
import dev.tsk.payments.recurring.RecurringStart;
import dev.tsk.payments.recurring.RecurringState;
import dev.tsk.payments.spi.WebhookRequest;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Plans renewed by the gateways: the subscription module's gateway port over tsk-payments' recurring providers. */
class RecurringBridgeTest {

    private static final Instant NOW = Instant.parse("2026-12-19T00:00:00Z");

    private final List<String> calls = new ArrayList<>();
    private RecurringState state;

    private RecurringProvider provider(String id) {
        return new RecurringProvider() {
            @Override public String id() { return id; }
            @Override public String createPlan(RecurringPlan p) {
                calls.add(id + " plan " + p.key() + " " + p.name());
                return id + "_" + p.code();
            }
            @Override public RecurringCheckout start(RecurringStart s) {
                calls.add(id + " start " + s.userId() + " " + s.planCode() + " " + s.providerPlanId() + " " + s.successUrl());
                return new RecurringCheckout("ref_1", "https://pay/" + id);
            }
            @Override public void changePlan(String sub, String plan, boolean atEnd) { calls.add(id + " change " + sub + " " + plan + " " + atEnd); }
            @Override public void cancel(String sub, boolean atEnd) { calls.add(id + " cancel " + sub + " " + atEnd); }
            @Override public RecurringState fetch(String sub) { return state; }
            @Override public RecurringEvent parseWebhook(WebhookRequest r) { return null; }
        };
    }

    private final TskPaymentsBillingGateway gateway = new TskPaymentsBillingGateway(
            new RecurringProviders(List.of(provider("stripe"), provider("razorpay"))), Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void aPriceIsCreatedAtEveryGatewayUnderThePlansNameAndVersion() {
        PlanVersion v = new PlanVersion("pro", 3, Plans.limits("pro", 1, 1), List.of(), "a", NOW);

        var ids = gateway.register(v, new PlanPrice("INR", 49_900, BillingInterval.MONTH, 1));

        assertThat(ids).containsEntry("stripe", "stripe_pro").containsEntry("razorpay", "razorpay_pro");
        assertThat(calls).containsExactly("stripe plan pro-v3-INR-MONTH-1 PRO", "razorpay plan pro-v3-INR-MONTH-1 PRO");
        assertThat(gateway.providers()).containsExactly("stripe", "razorpay");
    }

    @Test
    void checkoutChangeAndCancelGoToTheNamedGateway() {
        BillingGateway.Checkout c = gateway.start("razorpay", "u1", "pro", "plan_1", "https://ok", "https://no");
        gateway.changePlan("stripe", "sub_1", "price_2", true);
        gateway.cancel("stripe", "sub_1", false);

        assertThat(c).isEqualTo(new BillingGateway.Checkout("razorpay", "ref_1", "https://pay/razorpay"));
        assertThat(calls).containsExactly("razorpay start u1 pro plan_1 https://ok", "stripe change sub_1 price_2 true",
                "stripe cancel sub_1 false");
        assertThatThrownBy(() -> gateway.cancel("paypal", "x", true)).hasMessage("gateway_off: paypal");
    }

    @Test
    void paidUntilIsKnownOnlyWhileTheGatewaySaysPaidUp() {
        Instant end = NOW.plusSeconds(86_400);
        state = new RecurringState("sub_1", RecurringState.Status.ACTIVE, end);
        assertThat(gateway.paidUntil("stripe", "sub_1")).contains(end);

        state = new RecurringState("sub_1", RecurringState.Status.PAST_DUE, end);
        assertThat(gateway.paidUntil("stripe", "sub_1")).isEmpty();
        state = new RecurringState("sub_1", RecurringState.Status.ACTIVE, NOW.minusSeconds(1));
        assertThat(gateway.paidUntil("stripe", "sub_1")).isEmpty();
        state = null;
        assertThat(gateway.paidUntil("stripe", "sub_1")).isEmpty();
    }

    @Test
    void verifiedGatewayEventsBecomeRenewalNotices() {
        List<RenewalNotice> notices = new ArrayList<>();
        TskPlanRecurringListener listener = new TskPlanRecurringListener(notices::add);
        Instant end = NOW.plusSeconds(60);

        for (RecurringEvent.Type t : RecurringEvent.Type.values()) {
            listener.onEvent("stripe", new RecurringEvent("evt_" + t, t, "sub_1", "u1", "pro", end, NOW, null, "x"));
        }

        assertThat(notices).extracting(RenewalNotice::type).containsExactly(RenewalNotice.Type.ACTIVATED, RenewalNotice.Type.RENEWED,
                RenewalNotice.Type.PAYMENT_FAILED, RenewalNotice.Type.CANCELLED);
        assertThat(notices.get(0)).isEqualTo(new RenewalNotice("stripe", RenewalNotice.Type.ACTIVATED, "sub_1", "u1", "pro", end, NOW));
    }
}
