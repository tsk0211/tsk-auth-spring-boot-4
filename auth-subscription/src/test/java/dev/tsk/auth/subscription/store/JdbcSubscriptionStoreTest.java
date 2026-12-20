package dev.tsk.auth.subscription.store;

import dev.tsk.auth.core.model.SubscriptionHistoryEntry;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.subscription.support.SubscriptionDb;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

class JdbcSubscriptionStoreTest {

    private static final Instant T = Instant.parse("2026-12-01T00:00:00Z");

    private final SubscriptionDb db = new SubscriptionDb();
    private final JdbcSubscriptionStore store = new JdbcSubscriptionStore(db.jdbc);

    private static SubscriptionRecord rec(String plan, Status status, long rowVersion) {
        return new SubscriptionRecord("u1", plan, 2, status, T, T.plusSeconds(86_400), null, true, "razorpay", "sub_1",
                T.plusSeconds(5), rowVersion, T.plusSeconds(10), null, null, false);
    }

    @Test
    void aSubscriptionIsStoredOncePerUserAndReadBackWhole() {
        assertThat(store.insert(rec("pro", Status.ACTIVE, 1))).isTrue();
        assertThat(store.insert(rec("team", Status.ACTIVE, 1))).as("one per user").isFalse();

        SubscriptionRecord read = store.find("u1").orElseThrow();
        assertThat(read).isEqualTo(rec("pro", Status.ACTIVE, 1));
        assertThat(store.find("u2")).isEmpty();
    }

    @Test
    void anUpdateWinsOnlyAgainstTheRowVersionItRead() {
        store.insert(rec("pro", Status.ACTIVE, 1));

        assertThat(store.update(rec("team", Status.PAST_DUE, 2), 1)).isTrue();
        assertThat(store.update(rec("basic", Status.ACTIVE, 2), 1)).as("someone saved in between").isFalse();

        assertThat(store.find("u1").orElseThrow()).satisfies(r -> {
            assertThat(r.planCode()).isEqualTo("team");
            assertThat(r.status()).isEqualTo(Status.PAST_DUE);
            assertThat(r.rowVersion()).isEqualTo(2);
        });
    }

    @Test
    void historyIsNewestFirstLimitedAndKeepsLongReasonsShort() {
        store.appendHistory(new SubscriptionHistoryEntry("h1", "u1", T, "admin", "owner", "first", null, "pro@1", null, "ACTIVE"));
        store.appendHistory(new SubscriptionHistoryEntry("h2", "u1", T.plusSeconds(60), "webhook", null, "x".repeat(600),
                "pro@1", "team@1", "ACTIVE", "ACTIVE"));
        store.appendHistory(new SubscriptionHistoryEntry("h3", "u2", T, "admin", null, null, null, "pro@1", null, "ACTIVE"));

        assertThat(store.history("u1", 10)).extracting(SubscriptionHistoryEntry::id).containsExactly("h2", "h1");
        assertThat(store.history("u1", 1)).singleElement().satisfies(e -> {
            assertThat(e.reason()).hasSize(500);
            assertThat(e.fromPlan()).isEqualTo("pro@1");
            assertThat(e.toStatus()).isEqualTo("ACTIVE");
        });
        assertThat(store.history("u1", 0)).as("at least one").hasSize(1);
    }

    private static SubscriptionRecord ended(String user, String plan, Instant end, String ref) {
        return new SubscriptionRecord(user, plan, 1, Status.ACTIVE, T, end, null, false, ref == null ? null : "stripe", ref, T, 1, T,
                "basic", T.plusSeconds(1), true);
    }

    @Test
    void theNewColumnsAreStoredAndUpdated() {
        store.insert(ended("u1", "pro", T, "sub_1"));
        SubscriptionRecord read = store.find("u1").orElseThrow();
        assertThat(read.pendingPlanCode()).isEqualTo("basic");
        assertThat(read.paymentRetryAt()).isEqualTo(T.plusSeconds(1));
        assertThat(read.trialUsed()).isTrue();

        store.update(new SubscriptionRecord("u1", "pro", 1, Status.ACTIVE, T, T, null, false, null, null, T, 2, T, null, null, false), 1);
        SubscriptionRecord cleared = store.find("u1").orElseThrow();
        assertThat(cleared.pendingPlanCode()).isNull();
        assertThat(cleared.paymentRetryAt()).isNull();
        assertThat(cleared.trialUsed()).isFalse();
    }

    @Test
    void aGatewaySubscriptionIsFoundByItsReference() {
        store.insert(ended("u1", "pro", T, "sub_1"));
        store.insert(ended("u2", "pro", T, "sub_2"));

        assertThat(store.findByProvider("stripe", "sub_2")).get().extracting(SubscriptionRecord::userId).isEqualTo("u2");
        assertThat(store.findByProvider("razorpay", "sub_2")).isEmpty();
    }

    @Test
    void endedSubscriptionsAreListedOldestFirstWithoutTheFreePlan() {
        store.insert(ended("late", "pro", T.plusSeconds(200), null));
        store.insert(ended("early", "pro", T.plusSeconds(100), null));
        store.insert(ended("free", "free", T, null));
        store.insert(ended("running", "pro", T.plusSeconds(10_000), null));

        assertThat(store.findEnded(T.plusSeconds(300), "free", 10)).extracting(SubscriptionRecord::userId).containsExactly("early", "late");
        assertThat(store.findEnded(T.plusSeconds(300), "free", 1)).hasSize(1);
        assertThat(store.findEnded(T.plusSeconds(300), "free", 0)).as("at least one").hasSize(1);
    }
}
