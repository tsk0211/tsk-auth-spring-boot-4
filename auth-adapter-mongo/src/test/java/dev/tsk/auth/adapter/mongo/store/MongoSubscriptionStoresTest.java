package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.core.model.BillingInterval;
import dev.tsk.auth.core.model.PlanPrice;
import dev.tsk.auth.core.model.PlanRecord;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.model.SubscriptionPlan;
import dev.tsk.auth.core.model.SubscriptionRecord;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Plans, subscriptions and usage for auth-subscription in MongoDB. */
class MongoSubscriptionStoresTest extends AbstractMongoStoreTest {

    private static final Instant T = Instant.parse("2026-12-01T00:00:00Z");

    private SubscriptionRecord rec(String user, String plan, Instant end, String ref) {
        return new SubscriptionRecord(user, plan, 1, Status.ACTIVE, T, end, null, false, ref == null ? null : "stripe", ref, T, 1, T,
                "basic", T.plusSeconds(1), true);
    }

    @Test
    void aPlanVersionKeepsItsQuotasTrialAndGatewayIds() {
        MongoPlanStore store = new MongoPlanStore(mongo);
        store.createIndexes();
        SubscriptionPlan limits = new SubscriptionPlan();
        limits.setId("pro");
        limits.setName("Pro");
        limits.setFeatures(List.of("export"));
        limits.setQuotas(Map.of("api-calls", 1000L));
        limits.setTrialDays(14);
        PlanVersion v = new PlanVersion("pro", 1, limits, List.of(new PlanPrice("INR", 49_900, BillingInterval.MONTH, 1,
                Map.of("stripe", "price_1", "razorpay", "plan_1"))), "admin", T);

        assertThat(store.create(new PlanRecord("pro", PlanStatus.ACTIVE, 1, T), v)).isTrue();

        PlanVersion read = store.findVersion("pro", 1).orElseThrow();
        assertThat(read.limits().getQuotas()).containsEntry("api-calls", 1000L);
        assertThat(read.limits().getTrialDays()).isEqualTo(14);
        assertThat(read.price("INR").orElseThrow().providerPlanIds()).containsEntry("stripe", "price_1").containsEntry("razorpay", "plan_1");
    }

    @Test
    void subscriptionsKeepTheNewFieldsAndAreFoundByGatewayAndPeriodEnd() {
        MongoSubscriptionStore store = new MongoSubscriptionStore(mongo);
        store.createIndexes();
        store.insert(rec("late", "pro", T.plusSeconds(200), "sub_late"));
        store.insert(rec("early", "pro", T.plusSeconds(100), "sub_early"));
        store.insert(rec("free", "free", T, null));
        store.insert(rec("running", "pro", T.plusSeconds(10_000), null));

        SubscriptionRecord read = store.find("early").orElseThrow();
        assertThat(read.pendingPlanCode()).isEqualTo("basic");
        assertThat(read.paymentRetryAt()).isEqualTo(T.plusSeconds(1));
        assertThat(read.trialUsed()).isTrue();
        assertThat(store.findByProvider("stripe", "sub_late")).get().extracting(SubscriptionRecord::userId).isEqualTo("late");
        assertThat(store.findByProvider("razorpay", "sub_late")).isEmpty();
        assertThat(store.findEnded(T.plusSeconds(300), "free", 10)).extracting(SubscriptionRecord::userId)
                .containsExactly("early", "late");
        assertThat(store.findEnded(T.plusSeconds(300), "free", 0)).hasSize(1);
    }

    @Test
    void usageIsCountedAtomicallyPerUserKeyAndPeriod() {
        MongoUsageStore store = new MongoUsageStore(mongo);
        Instant p2 = T.plusSeconds(86_400 * 31L);

        assertThat(store.get("u1", "calls", T)).isZero();
        assertThat(store.add("u1", "calls", T, 2)).isEqualTo(2);
        assertThat(store.add("u1", "calls", T, 3)).isEqualTo(5);
        assertThat(store.add("u1", "calls", p2, 1)).isEqualTo(1);
        store.add("u1", "exports", T, 7);

        assertThat(store.get("u1", "calls", T)).isEqualTo(5);
        assertThat(store.all("u1", T)).containsEntry("calls", 5L).containsEntry("exports", 7L).hasSize(2);
        assertThat(store.all("u2", T)).isEmpty();
    }
}
