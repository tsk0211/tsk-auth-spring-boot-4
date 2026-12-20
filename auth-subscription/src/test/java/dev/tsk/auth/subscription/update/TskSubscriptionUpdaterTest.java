package dev.tsk.auth.subscription.update;

import dev.tsk.auth.core.id.TskIdGenerator;
import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionHistoryEntry;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.core.port.SubscriptionStore;
import dev.tsk.auth.subscription.enforce.PlanChangePolicy;
import dev.tsk.auth.subscription.support.StoreFixture;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static dev.tsk.auth.subscription.support.StoreFixture.NOW;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskSubscriptionUpdaterTest {

    private final StoreFixture f = new StoreFixture();
    private final TskSubscriptionUpdater updater = f.updater(PlanChangePolicy.KEEP_VERSION);
    private static final Instant END = NOW.plus(Duration.ofDays(30));

    @Test
    void aNewSubscriptionStartsOnTheCurrentPlanVersionAndIsRecorded() {
        SubscriptionRecord rec = updater.apply(SubscriptionChange.forUser("u1").plan("pro").periodEnd(END)
                .provider("razorpay", "sub_1").source("webhook").reason("paid").build());

        assertThat(rec.planVersion()).isEqualTo(2);
        assertThat(rec.status()).isEqualTo(Status.ACTIVE);
        assertThat(rec.periodStart()).isEqualTo(NOW);
        assertThat(rec.periodEnd()).isEqualTo(END);
        assertThat(rec.provider()).isEqualTo("razorpay");
        assertThat(rec.rowVersion()).isEqualTo(1);
        assertThat(updater.current("u1")).contains(rec);
        assertThat(f.subscriptions.history("u1", 5)).singleElement().satisfies(h -> {
            assertThat(h.toPlan()).isEqualTo("pro@2");
            assertThat(h.fromPlan()).isNull();
            assertThat(h.source()).isEqualTo("webhook");
        });
        assertThat(f.audit.committed).singleElement().asString()
                .startsWith("subscription.change user=u1 plan:null->pro@2 status:null->ACTIVE")
                .contains("source=webhook", "reason=paid").doesNotContain(" by ");
    }

    @Test
    void keepVersionLeavesASubscriberOnTheVersionTheyHaveUntilThePlanChanges() {
        updater.apply(SubscriptionChange.forUser("u1").plan("pro").build());
        f.db.jdbc.update("UPDATE tsk_auth_subscription SET plan_version = 1");

        SubscriptionRecord renewed = updater.apply(SubscriptionChange.forUser("u1").renewal(true).periodEnd(END).build());
        assertThat(renewed.planVersion()).as("keep-version ignores renewals").isEqualTo(1);
        assertThat(renewed.periodStart()).isEqualTo(NOW);

        SubscriptionRecord moved = updater.apply(SubscriptionChange.forUser("u1").plan("basic").actor("owner").source("admin").build());
        assertThat(moved.planVersion()).isEqualTo(1);
        assertThat(moved.planCode()).isEqualTo("basic");
        assertThat(f.audit.committed).last().asString().contains("by user:owner");
    }

    @Test
    void onRenewalMovesToTheCurrentVersionOnlyWhenThePeriodRenews() {
        TskSubscriptionUpdater onRenewal = f.updater(PlanChangePolicy.ON_RENEWAL);
        onRenewal.apply(SubscriptionChange.forUser("u1").plan("pro").build());
        f.db.jdbc.update("UPDATE tsk_auth_subscription SET plan_version = 1");

        assertThat(onRenewal.apply(SubscriptionChange.forUser("u1").status(Status.ACTIVE).build()).planVersion()).isEqualTo(1);
        assertThat(onRenewal.apply(SubscriptionChange.forUser("u1").renewal(true).build()).planVersion()).isEqualTo(2);
    }

    @Test
    void immediateAlwaysUsesTheCurrentVersion() {
        TskSubscriptionUpdater immediate = f.updater(PlanChangePolicy.IMMEDIATE);
        immediate.apply(SubscriptionChange.forUser("u1").plan("pro").build());
        f.db.jdbc.update("UPDATE tsk_auth_subscription SET plan_version = 1");

        assertThat(immediate.apply(SubscriptionChange.forUser("u1").cancelAtPeriodEnd(true).build()).planVersion()).isEqualTo(2);
        assertThat(new TskSubscriptionUpdater(f.subscriptions, f.catalog, null, null, new TskIdGenerator(), f.clock)
                .apply(SubscriptionChange.forUser("u2").plan("pro").build()).planVersion()).isEqualTo(2);
    }

    @Test
    void fieldsNotInTheChangeKeepTheirValuesAndAMovedPeriodClearsGrace() {
        updater.apply(SubscriptionChange.forUser("u1").plan("pro").periodEnd(END).cancelAtPeriodEnd(true)
                .provider("stripe", "sub_9").build());
        f.db.jdbc.update("UPDATE tsk_auth_subscription SET grace_until = ?", java.sql.Timestamp.from(END.plusSeconds(60)));

        SubscriptionRecord same = updater.apply(SubscriptionChange.forUser("u1").reason("note only").build());
        assertThat(same.graceUntil()).as("period and status unchanged, grace kept").isEqualTo(END.plusSeconds(60));
        assertThat(same.cancelAtPeriodEnd()).isTrue();
        assertThat(same.provider()).isEqualTo("stripe");
        assertThat(same.providerRef()).isEqualTo("sub_9");
        assertThat(same.rowVersion()).isEqualTo(2);

        SubscriptionRecord open = updater.apply(SubscriptionChange.forUser("u1").noPeriodEnd().build());
        assertThat(open.periodEnd()).isNull();
        assertThat(open.graceUntil()).isNull();
    }

    @Test
    void aChangeOlderThanTheLastOneAppliedIsIgnored() {
        updater.apply(SubscriptionChange.forUser("u1").plan("pro").eventAt(NOW).build());

        SubscriptionRecord kept = updater.apply(SubscriptionChange.forUser("u1").status(Status.CANCELLED)
                .eventAt(NOW.minusSeconds(60)).build());
        assertThat(kept.status()).isEqualTo(Status.ACTIVE);

        SubscriptionRecord newer = updater.apply(SubscriptionChange.forUser("u1").status(Status.SUSPENDED)
                .eventAt(NOW.plusSeconds(60)).build());
        assertThat(newer.status()).isEqualTo(Status.SUSPENDED);
        assertThat(newer.lastEventAt()).isEqualTo(NOW.plusSeconds(60));
    }

    @Test
    void unknownArchivedOrMissingPlansAreRefused() {
        assertThatThrownBy(() -> updater.apply(SubscriptionChange.forUser("u1").build()))
                .hasMessage("a plan is required for a new subscription");
        assertThatThrownBy(() -> updater.apply(SubscriptionChange.forUser("u1").plan("gold").build()))
                .hasMessage("unknown plan: gold");
        assertThatThrownBy(() -> updater.apply(SubscriptionChange.forUser("u1").plan("legacy").build()))
                .hasMessage("plan legacy is archived");
        assertThatThrownBy(() -> new TskSubscriptionUpdater(f.subscriptions, f.catalog, null, null, null, f.clock))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void aSaveThatKeepsLosingTheRaceGivesUpAfterThreeTries() {
        SubscriptionStore losing = new SubscriptionStore() {
            @Override public Optional<SubscriptionRecord> find(String userId) { return f.subscriptions.find(userId); }
            @Override public boolean insert(SubscriptionRecord rec) { return false; }
            @Override public boolean update(SubscriptionRecord rec, long expected) { return false; }
            @Override public void appendHistory(SubscriptionHistoryEntry entry) { }
            @Override public List<SubscriptionHistoryEntry> history(String userId, int limit) { return List.of(); }
            @Override public Optional<SubscriptionRecord> findByProvider(String p, String r) { return Optional.empty(); }
            @Override public List<SubscriptionRecord> findEnded(java.time.Instant before, String free, int limit) { return List.of(); }
        };
        TskSubscriptionUpdater u = new TskSubscriptionUpdater(losing, f.catalog, null, null, new TskIdGenerator(), f.clock);

        assertThatThrownBy(() -> u.apply(SubscriptionChange.forUser("u1").plan("pro").build()))
                .hasMessageContaining("being changed by someone else");
    }

    @Test
    void aHistoryThatCannotBeWrittenDoesNotUndoTheChange() {
        SubscriptionStore noHistory = new SubscriptionStore() {
            @Override public Optional<SubscriptionRecord> find(String userId) { return f.subscriptions.find(userId); }
            @Override public boolean insert(SubscriptionRecord rec) { return f.subscriptions.insert(rec); }
            @Override public boolean update(SubscriptionRecord rec, long expected) { return f.subscriptions.update(rec, expected); }
            @Override public void appendHistory(SubscriptionHistoryEntry entry) { throw new IllegalStateException("disk full"); }
            @Override public List<SubscriptionHistoryEntry> history(String userId, int limit) { return List.of(); }
            @Override public Optional<SubscriptionRecord> findByProvider(String p, String r) { return Optional.empty(); }
            @Override public List<SubscriptionRecord> findEnded(java.time.Instant before, String free, int limit) { return List.of(); }
        };

        SubscriptionRecord rec = new TskSubscriptionUpdater(noHistory, f.catalog, null, f.audit, new TskIdGenerator(), f.clock)
                .apply(SubscriptionChange.forUser("u1").plan("basic").actor("svc").source("webhook").build());

        assertThat(f.subscriptions.find("u1")).contains(rec);
        assertThat(f.audit.committed).singleElement().asString().contains("by webhook:svc");
    }

    @Test
    void thePendingPlanTheRetryDateTheGatewayAndTheTrialAreKeptAndCleared() {
        TskSubscriptionUpdater updater = f.updater(null);
        java.time.Instant asked = StoreFixture.NOW.plusSeconds(60);
        SubscriptionRecord set = updater.apply(SubscriptionChange.forUser("u1").plan("pro").provider("stripe", "sub_1")
                .pendingPlan("basic").paymentRetryAt(asked).trialUsed(true).build());
        assertThat(set.pendingPlanCode()).isEqualTo("basic");
        assertThat(set.paymentRetryAt()).isEqualTo(asked);
        assertThat(set.trialUsed()).isTrue();
        assertThat(set.providerManaged()).isTrue();

        SubscriptionRecord kept = updater.apply(SubscriptionChange.forUser("u1").reason("nothing").build());
        assertThat(kept.pendingPlanCode()).isEqualTo("basic");
        assertThat(kept.paymentRetryAt()).isEqualTo(asked);
        assertThat(kept.trialUsed()).isTrue();
        assertThat(kept.provider()).isEqualTo("stripe");

        SubscriptionRecord cleared = updater.apply(SubscriptionChange.forUser("u1").noPendingPlan().noPaymentRetry().noProvider()
                .trialUsed(false).build());
        assertThat(cleared.pendingPlanCode()).isNull();
        assertThat(cleared.paymentRetryAt()).isNull();
        assertThat(cleared.provider()).isNull();
        assertThat(cleared.providerRef()).isNull();
        assertThat(cleared.providerManaged()).isFalse();
        assertThat(cleared.trialUsed()).isFalse();

        assertThatThrownBy(() -> updater.apply(SubscriptionChange.forUser("u1").pendingPlan("gold").build()))
                .hasMessage("unknown plan: gold");
        assertThatThrownBy(() -> updater.apply(SubscriptionChange.forUser("u1").pendingPlan("legacy").build()))
                .hasMessage("plan legacy is archived");
    }
}
