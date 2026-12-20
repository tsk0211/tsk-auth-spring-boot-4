package dev.tsk.auth.subscription.renewal;

import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.core.port.SubscriptionStore;
import dev.tsk.auth.subscription.support.RecordingBilling;
import dev.tsk.auth.subscription.support.RecordingNotifier;
import dev.tsk.auth.subscription.support.StoreFixture;
import dev.tsk.auth.subscription.update.TskSubscriptionUpdater;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;

import static dev.tsk.auth.subscription.support.StoreFixture.NOW;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class TskRenewalJobTest {

    private static final Instant END = NOW.plus(Duration.ofDays(30));

    private final StoreFixture f = new StoreFixture();
    private final TskSubscriptionUpdater updates = f.updater(null);
    private final RecordingBilling billing = new RecordingBilling();
    private final RecordingNotifier notices = new RecordingNotifier();

    private TskRenewalJob job(RenewalGatewayChoice choice) {
        return new TskRenewalJob(f.subscriptions, updates, choice == RenewalGatewayChoice.NONE ? null : billing, notices, "free",
                Duration.ofDays(3), Duration.ofDays(3), Duration.ofHours(1), 10, f.clock);
    }

    private enum RenewalGatewayChoice { GATEWAY, NONE }

    private void subscribe(String user, SubscriptionChange.Builder extra) {
        updates.apply(extra.plan("pro").status(Status.ACTIVE).periodEnd(END).build());
    }

    private SubscriptionRecord rec(String user) {
        return f.subscriptions.find(user).orElseThrow();
    }

    private void at(Duration afterEnd) {
        f.clock.set(END.plus(afterEnd));
    }

    @Test
    void aMissedRenewalWebhookIsCaughtByAskingTheGateway() {
        subscribe("u1", SubscriptionChange.forUser("u1").provider("stripe", "sub_1").pendingPlan("basic"));
        at(Duration.ofHours(2));
        Instant next = END.plus(Duration.ofDays(30));
        billing.paid.put("sub_1", next);

        assertThat(job(RenewalGatewayChoice.GATEWAY).runOnce()).isEqualTo(1);

        assertThat(rec("u1").periodEnd()).isEqualTo(next);
        assertThat(rec("u1").planCode()).as("the booked change applies on renewal").isEqualTo("basic");
        assertThat(notices.sent).containsExactly("renewed u1 basic");
    }

    @Test
    void anUnpaidRenewalWaitsThenAsksToPayThenRemovesThePlan() {
        subscribe("u1", SubscriptionChange.forUser("u1").provider("stripe", "sub_1"));
        TskRenewalJob job = job(RenewalGatewayChoice.GATEWAY);

        at(Duration.ofDays(2));
        assertThat(job.runOnce()).as("still waiting for the webhook").isZero();
        assertThat(notices.sent).isEmpty();

        at(Duration.ofDays(3));
        assertThat(job.runOnce()).isEqualTo(1);
        assertThat(rec("u1").status()).isEqualTo(Status.PAST_DUE);
        assertThat(rec("u1").paymentRetryAt()).isEqualTo(END.plus(Duration.ofDays(3)));
        assertThat(notices.sent).containsExactly("paymentFailed u1 pro");

        at(Duration.ofDays(5));
        assertThat(job.runOnce()).as("the user still has time to pay").isZero();

        at(Duration.ofDays(6));
        assertThat(job.runOnce()).isEqualTo(1);
        assertThat(rec("u1").planCode()).isEqualTo("free");
        assertThat(rec("u1").providerManaged()).isFalse();
        assertThat(billing.calls).last().isEqualTo("cancel stripe sub_1 false");
        assertThat(notices.sent).last().isEqualTo("removed u1 pro payment_failed");
        assertThat(job.runOnce()).as("nothing left to do").isZero();
    }

    @Test
    void aPaymentDuringTheRetryWindowKeepsThePlan() {
        subscribe("u1", SubscriptionChange.forUser("u1").provider("stripe", "sub_1"));
        TskRenewalJob job = job(RenewalGatewayChoice.GATEWAY);
        at(Duration.ofDays(3));
        job.runOnce();

        at(Duration.ofDays(6));
        billing.paid.put("sub_1", END.plus(Duration.ofDays(36)));
        job.runOnce();

        assertThat(rec("u1").planCode()).isEqualTo("pro");
        assertThat(rec("u1").status()).isEqualTo(Status.ACTIVE);
        assertThat(rec("u1").paymentRetryAt()).isNull();
    }

    @Test
    void aGatewayThatCannotBeReachedStillLetsTheRetryRun() {
        subscribe("u1", SubscriptionChange.forUser("u1").provider("stripe", "sub_1"));
        billing.failure = new IllegalStateException("stripe down");
        at(Duration.ofDays(3));
        job(RenewalGatewayChoice.GATEWAY).runOnce();
        at(Duration.ofDays(6));
        job(RenewalGatewayChoice.GATEWAY).runOnce();

        assertThat(rec("u1").planCode()).as("removed here even though the gateway cancel failed").isEqualTo("free");
    }

    @Test
    void withoutAGatewayModuleTheWebhookIsAllThereIs() {
        subscribe("u1", SubscriptionChange.forUser("u1").provider("stripe", "sub_1"));
        at(Duration.ofDays(3));
        job(RenewalGatewayChoice.NONE).runOnce();
        at(Duration.ofDays(6));
        job(RenewalGatewayChoice.NONE).runOnce();

        assertThat(rec("u1").planCode()).isEqualTo("free");
        assertThat(billing.calls).isEmpty();
    }

    @Test
    void cancelledExpiredAndUnpaidTrialSubscriptionsEndOnTheFreePlan() {
        subscribe("c1", SubscriptionChange.forUser("c1").cancelAtPeriodEnd(true).provider("stripe", "sub_c"));
        subscribe("c2", SubscriptionChange.forUser("c2"));
        updates.apply(SubscriptionChange.forUser("c2").status(Status.CANCELLED).build());
        subscribe("e1", SubscriptionChange.forUser("e1"));
        updates.apply(SubscriptionChange.forUser("e1").status(Status.EXPIRED).build());
        updates.apply(SubscriptionChange.forUser("t1").plan("pro").status(Status.TRIAL).periodEnd(END).build());
        at(Duration.ofMinutes(1));

        assertThat(job(RenewalGatewayChoice.GATEWAY).runOnce()).isEqualTo(4);

        for (String u : new String[]{"c1", "c2", "e1", "t1"}) assertThat(rec(u).planCode()).as(u).isEqualTo("free");
        assertThat(notices.sent).containsExactlyInAnyOrder("cancelled c1 pro", "cancelled c2 pro", "expired e1 pro expired",
                "expired t1 pro trial_ended");
    }

    @Test
    void aSubscriptionNoGatewayRenewsEndsAfterTheWaitAndRetryWindow() {
        subscribe("u1", SubscriptionChange.forUser("u1"));
        TskRenewalJob job = job(RenewalGatewayChoice.GATEWAY);

        at(Duration.ofDays(5));
        assertThat(job.runOnce()).isZero();
        at(Duration.ofDays(6));
        assertThat(job.runOnce()).isEqualTo(1);
        assertThat(rec("u1").planCode()).isEqualTo("free");
        assertThat(notices.sent).containsExactly("expired u1 pro period_ended");
    }

    @Test
    void suspendedSubscriptionsAreLeftToAdmins() {
        subscribe("u1", SubscriptionChange.forUser("u1"));
        updates.apply(SubscriptionChange.forUser("u1").status(Status.SUSPENDED).build());
        at(Duration.ofDays(30));

        assertThat(job(RenewalGatewayChoice.GATEWAY).runOnce()).isZero();
        assertThat(job(RenewalGatewayChoice.GATEWAY).settle(new SubscriptionRecord("x", "pro", 1, Status.ACTIVE, null, null, null,
                false, null, null, null, 1, NOW, null, null, false))).as("no end date").isFalse();
    }

    @Test
    void oneFailingSubscriptionDoesNotStopTheOthers() {
        SubscriptionStore store = mock(SubscriptionStore.class);
        SubscriptionRecord broken = new SubscriptionRecord("u1", "pro", 1, Status.EXPIRED, NOW, END, null, false, null, null, null, 1,
                NOW, null, null, false);
        when(store.findEnded(any(), anyString(), anyInt())).thenReturn(java.util.List.of(broken));
        when(store.find(anyString())).thenThrow(new IllegalStateException("db down"));
        TskRenewalJob job = new TskRenewalJob(store, new TskSubscriptionUpdater(store, f.catalog, null, null,
                new dev.tsk.auth.core.id.TskIdGenerator(), f.clock), null, notices, "free", null, null, null, 0, f.clock);

        assertThat(job.runOnce()).isZero();
    }

    @Test
    void theJobStartsAndStopsOnItsOwnThread() {
        TskRenewalJob job = job(RenewalGatewayChoice.GATEWAY);
        assertThat(job.isRunning()).isFalse();
        job.start();
        job.start();
        assertThat(job.isRunning()).isTrue();
        job.stop();
        job.stop();
        assertThat(job.isRunning()).isFalse();
    }

    @Test
    void theScheduledRunSettlesEndedSubscriptions() throws Exception {
        updates.apply(SubscriptionChange.forUser("u1").plan("pro").status(Status.ACTIVE).periodEnd(END).build());
        updates.apply(SubscriptionChange.forUser("u1").status(Status.EXPIRED).build());
        at(Duration.ofMinutes(1));
        TskRenewalJob job = new TskRenewalJob(f.subscriptions, updates, null, notices, "free", null, null, Duration.ofMillis(1), 10, f.clock);

        job.start();
        try {
            long until = System.currentTimeMillis() + 5_000;
            while (!rec("u1").planCode().equals("free") && System.currentTimeMillis() < until) Thread.sleep(50);
        } finally {
            job.stop();
        }
        assertThat(rec("u1").planCode()).isEqualTo("free");
    }
}
