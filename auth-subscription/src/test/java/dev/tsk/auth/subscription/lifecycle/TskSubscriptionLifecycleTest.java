package dev.tsk.auth.subscription.lifecycle;

import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.subscription.renewal.BillingGateway;
import dev.tsk.auth.subscription.support.RecordingBilling;
import dev.tsk.auth.subscription.support.RecordingNotifier;
import dev.tsk.auth.subscription.support.StoreFixture;
import dev.tsk.auth.subscription.update.TskSubscriptionUpdater;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.NoSuchElementException;

import static dev.tsk.auth.subscription.support.StoreFixture.NOW;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskSubscriptionLifecycleTest {

    private final StoreFixture f = new StoreFixture();
    private final TskSubscriptionUpdater updates = f.updater(null);
    private final RecordingBilling billing = new RecordingBilling();
    private final RecordingNotifier notices = new RecordingNotifier();
    private final TskSubscriptionLifecycle lifecycle = new TskSubscriptionLifecycle(updates, f.catalog, billing, notices, "free",
            "https://app/ok", "https://app/no", f.clock);

    @BeforeEach
    void plans() {
        f.addGatewayPlan("team", 14, 20);
        f.addGatewayPlan("scale", 0, 50);
    }

    private void onGateway(String plan) {
        updates.apply(SubscriptionChange.forUser("u1").plan(plan).status(Status.ACTIVE).periodEnd(NOW.plus(Duration.ofDays(30)))
                .provider("stripe", "sub_1").build());
    }

    @Test
    void checkoutOpensTheGatewayPageForThePlansPriceInTheChosenCurrency() {
        BillingGateway.Checkout c = lifecycle.checkout("u1", "team", "usd", null);

        assertThat(c.url()).isEqualTo("https://pay.example/cs_1");
        assertThat(billing.calls).containsExactly("start stripe u1 team price_team_usd https://app/ok https://app/no");
        lifecycle.checkout("u1", "team", null, "razorpay");
        assertThat(billing.calls).last().isEqualTo("start razorpay u1 team plan_team https://app/ok https://app/no");
    }

    @Test
    void checkoutIsRefusedWhenItCannotWork() {
        assertThatThrownBy(() -> lifecycle.checkout("u1", "basic", null, "nowhere")).hasMessage("plan_not_at_gateway");
        assertThatThrownBy(() -> lifecycle.checkout("u1", "free", null, null)).hasMessage("plan is free");
        assertThatThrownBy(() -> lifecycle.checkout("u1", "legacy", null, null)).hasMessage("plan_not_open");
        assertThatThrownBy(() -> lifecycle.checkout("u1", "gold", null, null)).isInstanceOf(NoSuchElementException.class);
        onGateway("team");
        assertThatThrownBy(() -> lifecycle.checkout("u1", "scale", null, null)).hasMessage("already_subscribed");
        assertThatThrownBy(() -> off().checkout("u1", "team", null, null)).hasMessage("billing_off");
    }

    @Test
    void aTrialRunsForThePlansDaysAndOnlyOnce() {
        SubscriptionRecord trial = lifecycle.startTrial("u1", "team");

        assertThat(trial.status()).isEqualTo(Status.TRIAL);
        assertThat(trial.periodEnd()).isEqualTo(NOW.plus(Duration.ofDays(14)));
        assertThat(trial.trialUsed()).isTrue();
        assertThat(notices.sent).containsExactly("started u1 team true");

        updates.apply(Changes.toFree("u1", "free", "test", null, "trial_ended"));
        assertThatThrownBy(() -> lifecycle.startTrial("u1", "team")).hasMessage("trial_used");
        assertThatThrownBy(() -> lifecycle.startTrial("u2", "scale")).hasMessage("plan_has_no_trial");
        onGateway("scale");
        f.subscriptions.find("u1");
        assertThatThrownBy(() -> lifecycle.startTrial("u3", "legacy")).hasMessage("plan_not_open");
    }

    @Test
    void aPayingUserCannotStartATrial() {
        updates.apply(SubscriptionChange.forUser("u9").plan("scale").status(Status.ACTIVE).build());

        assertThatThrownBy(() -> lifecycle.startTrial("u9", "team")).hasMessage("already_subscribed");
    }

    @Test
    void anUpgradeOnTheGatewayAppliesNowAndADowngradeAtThePeriodEnd() {
        onGateway("team");

        SubscriptionRecord now = lifecycle.changePlan("u1", "scale", PlanChangeTiming.NOW);
        assertThat(now.planCode()).isEqualTo("scale");
        assertThat(billing.calls).containsExactly("change stripe sub_1 price_scale false");

        SubscriptionRecord later = lifecycle.changePlan("u1", "team", PlanChangeTiming.PERIOD_END);
        assertThat(later.planCode()).isEqualTo("scale");
        assertThat(later.pendingPlanCode()).isEqualTo("team");
        assertThat(billing.calls).last().isEqualTo("change stripe sub_1 price_team true");

        assertThat(lifecycle.changePlan("u1", "scale", PlanChangeTiming.NOW)).as("already on it").isEqualTo(f.subscriptions.find("u1").orElseThrow());
    }

    @Test
    void aSubscriptionTheGatewayDoesNotManageChangesAtOnce() {
        updates.apply(SubscriptionChange.forUser("u1").plan("basic").status(Status.ACTIVE).build());

        SubscriptionRecord r = lifecycle.changePlan("u1", "pro", PlanChangeTiming.PERIOD_END);

        assertThat(r.planCode()).isEqualTo("pro");
        assertThat(billing.calls).isEmpty();
    }

    @Test
    void aPlanChangeNeedsAPaidPlanFirst() {
        assertThatThrownBy(() -> lifecycle.changePlan("u1", "team", PlanChangeTiming.NOW)).hasMessage("checkout_required");
        lifecycle.startTrial("u1", "team");
        assertThatThrownBy(() -> lifecycle.changePlan("u1", "scale", PlanChangeTiming.NOW)).hasMessage("checkout_required");
        updates.apply(SubscriptionChange.forUser("u2").plan("basic").status(Status.ACTIVE).provider("stripe", "sub_2").build());
        assertThatThrownBy(() -> lifecycle.changePlan("u2", "pro", PlanChangeTiming.NOW)).hasMessage("plan_not_at_gateway");
        assertThatThrownBy(() -> off().changePlan("u2", "team", PlanChangeTiming.NOW)).hasMessage("billing_off");
    }

    @Test
    void movingToTheFreePlanIsACancel() {
        onGateway("team");

        SubscriptionRecord r = lifecycle.changePlan("u1", "free", PlanChangeTiming.PERIOD_END);

        assertThat(r.cancelAtPeriodEnd()).isTrue();
        assertThat(r.planCode()).isEqualTo("team");
        assertThat(billing.calls).containsExactly("cancel stripe sub_1 true");
    }

    @Test
    void cancellingNowGoesBackToTheFreePlanAndTellsTheUser() {
        onGateway("team");

        SubscriptionRecord r = lifecycle.cancel("u1", false);

        assertThat(r.planCode()).isEqualTo("free");
        assertThat(r.periodEnd()).isNull();
        assertThat(r.provider()).isNull();
        assertThat(billing.calls).containsExactly("cancel stripe sub_1 false");
        assertThat(notices.sent).containsExactly("cancelled u1 team");
        assertThatThrownBy(() -> lifecycle.cancel("u1", true)).hasMessage("nothing_to_cancel");
        assertThatThrownBy(() -> lifecycle.cancel("nobody", true)).hasMessage("nothing_to_cancel");
    }

    @Test
    void cancellingAtPeriodEndWithNoEndLeftEndsNow() {
        updates.apply(SubscriptionChange.forUser("u1").plan("basic").status(Status.ACTIVE).build());

        assertThat(lifecycle.cancel("u1", true).planCode()).isEqualTo("free");
        assertThat(billing.calls).isEmpty();
    }

    @Test
    void anArchivedTargetIsNotOpen() {
        onGateway("team");
        f.plans.setStatus("scale", PlanStatus.ARCHIVED);
        f.catalog.refresh();

        assertThatThrownBy(() -> lifecycle.changePlan("u1", "scale", PlanChangeTiming.NOW)).hasMessage("plan_not_open");
    }

    private TskSubscriptionLifecycle off() {
        return new TskSubscriptionLifecycle(updates, f.catalog, null, notices, "free", null, null, f.clock);
    }
}
