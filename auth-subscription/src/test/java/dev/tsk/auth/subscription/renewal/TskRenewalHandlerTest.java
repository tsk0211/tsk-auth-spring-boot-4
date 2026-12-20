package dev.tsk.auth.subscription.renewal;

import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.subscription.support.RecordingBilling;
import dev.tsk.auth.subscription.support.RecordingNotifier;
import dev.tsk.auth.subscription.support.StoreFixture;
import dev.tsk.auth.subscription.update.TskSubscriptionUpdater;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;

import static dev.tsk.auth.subscription.renewal.RenewalNotice.Type.ACTIVATED;
import static dev.tsk.auth.subscription.renewal.RenewalNotice.Type.CANCELLED;
import static dev.tsk.auth.subscription.renewal.RenewalNotice.Type.PAYMENT_FAILED;
import static dev.tsk.auth.subscription.renewal.RenewalNotice.Type.RENEWED;
import static dev.tsk.auth.subscription.support.StoreFixture.NOW;
import static org.assertj.core.api.Assertions.assertThat;

class TskRenewalHandlerTest {

    private static final Instant END = NOW.plus(Duration.ofDays(30));

    private final StoreFixture f = new StoreFixture();
    private final TskSubscriptionUpdater updates = f.updater(null);
    private final RecordingBilling billing = new RecordingBilling();
    private final RecordingNotifier notices = new RecordingNotifier();
    private final TskRenewalHandler handler = new TskRenewalHandler(f.subscriptions, updates, billing, notices, "free");

    private static RenewalNotice notice(RenewalNotice.Type type, String user, String plan, Instant end, Instant at) {
        return new RenewalNotice("stripe", type, "sub_1", user, plan, end, at);
    }

    private SubscriptionRecord rec() {
        return f.subscriptions.find("u1").orElseThrow();
    }

    @Test
    void theFirstPaymentPutsTheUserOnThePlanUntilThePeriodEnd() {
        handler.handle(notice(ACTIVATED, "u1", "pro", END, NOW));

        assertThat(rec().planCode()).isEqualTo("pro");
        assertThat(rec().status()).isEqualTo(Status.ACTIVE);
        assertThat(rec().periodEnd()).isEqualTo(END);
        assertThat(rec().provider()).isEqualTo("stripe");
        assertThat(rec().providerRef()).isEqualTo("sub_1");
        assertThat(notices.sent).containsExactly("started u1 pro false");
    }

    @Test
    void anActivationWithoutAPeriodEndAsksTheGateway() {
        billing.paid.put("sub_1", END);

        handler.handle(notice(RENEWED, "u1", "pro", null, NOW));

        assertThat(rec().periodEnd()).isEqualTo(END);
        assertThat(billing.calls).containsExactly("ask stripe sub_1");
    }

    @Test
    void aRenewalMovesThePeriodClearsTheRetryAndAppliesAPendingPlan() {
        handler.handle(notice(ACTIVATED, "u1", "pro", END, NOW));
        updates.apply(SubscriptionChange.forUser("u1").status(Status.PAST_DUE).paymentRetryAt(NOW).pendingPlan("basic").build());

        Instant next = END.plus(Duration.ofDays(30));
        handler.handle(notice(RENEWED, null, null, next, NOW.plusSeconds(10)));

        assertThat(rec().status()).isEqualTo(Status.ACTIVE);
        assertThat(rec().periodEnd()).isEqualTo(next);
        assertThat(rec().paymentRetryAt()).isNull();
        assertThat(rec().planCode()).isEqualTo("basic");
        assertThat(rec().pendingPlanCode()).isNull();
        assertThat(notices.sent).last().isEqualTo("renewed u1 basic");
    }

    @Test
    void aFailedPaymentMakesItPastDueWithoutTellingTheUserYet() {
        handler.handle(notice(ACTIVATED, "u1", "pro", END, NOW));

        handler.handle(notice(PAYMENT_FAILED, null, null, null, NOW.plusSeconds(5)));

        assertThat(rec().status()).isEqualTo(Status.PAST_DUE);
        assertThat(rec().periodEnd()).isEqualTo(END);
        assertThat(notices.sent).containsExactly("started u1 pro false");
    }

    @Test
    void aCancelAtTheGatewayGoesBackToTheFreePlan() {
        handler.handle(notice(ACTIVATED, "u1", "pro", END, NOW));

        handler.handle(notice(CANCELLED, null, null, null, NOW.plusSeconds(5)));

        assertThat(rec().planCode()).isEqualTo("free");
        assertThat(rec().providerManaged()).isFalse();
        assertThat(notices.sent).last().isEqualTo("cancelled u1 pro");
    }

    @Test
    void noticesForUnknownSubscriptionsAreIgnored() {
        handler.handle(notice(PAYMENT_FAILED, "u1", "pro", null, NOW));
        handler.handle(notice(ACTIVATED, null, "pro", END, NOW));
        handler.handle(notice(ACTIVATED, "u1", null, END, NOW));
        handler.handle(new RenewalNotice("stripe", RENEWED, null, null, null, END, NOW));

        assertThat(f.subscriptions.find("u1")).isEmpty();
        assertThat(notices.sent).isEmpty();
    }

    @Test
    void withoutAGatewayAMissingPeriodEndStaysOpen() {
        new TskRenewalHandler(f.subscriptions, updates, null, notices, "free").handle(notice(ACTIVATED, "u1", "pro", null, NOW));

        assertThat(rec().periodEnd()).isNull();
    }
}
