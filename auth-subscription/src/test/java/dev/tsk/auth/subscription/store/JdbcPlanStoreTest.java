package dev.tsk.auth.subscription.store;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.BillingInterval;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.subscription.support.SubscriptionDb;
import org.junit.jupiter.api.Test;

import static dev.tsk.auth.subscription.support.Plans.plan;
import static dev.tsk.auth.subscription.support.Plans.version;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JdbcPlanStoreTest {

    private final SubscriptionDb db = new SubscriptionDb();
    private final JdbcPlanStore store = new JdbcPlanStore(db.jdbc, db.tx, new ObjectMapper().findAndRegisterModules());

    @Test
    void aPlanIsStoredWithItsFirstVersionAndReadBack() {
        assertThat(store.create(plan("pro", PlanStatus.ACTIVE, 1), version("pro", 1, 5))).isTrue();

        assertThat(store.find("pro")).hasValueSatisfying(p -> {
            assertThat(p.status()).isEqualTo(PlanStatus.ACTIVE);
            assertThat(p.currentVersion()).isEqualTo(1);
        });
        PlanVersion v1 = store.findVersion("pro", 1).orElseThrow();
        assertThat(v1.limits().getMaxSessions()).isEqualTo(5);
        assertThat(v1.limits().getFeatures()).containsExactly("password_auth");
        assertThat(v1.prices()).singleElement().satisfies(p -> {
            assertThat(p.currency()).isEqualTo("INR");
            assertThat(p.amountMinor()).isEqualTo(49_900);
            assertThat(p.interval()).isEqualTo(BillingInterval.MONTH);
        });
        assertThat(v1.createdBy()).isEqualTo("admin");
    }

    @Test
    void aSecondPlanWithTheSameCodeIsRefused() {
        store.create(plan("pro", PlanStatus.ACTIVE, 1), version("pro", 1, 5));

        assertThat(store.create(plan("pro", PlanStatus.DRAFT, 1), version("pro", 1, 9))).isFalse();
        assertThat(store.findVersion("pro", 1).orElseThrow().limits().getMaxSessions()).isEqualTo(5);
    }

    @Test
    void aNewVersionMovesTheCurrentOneOnlyFromTheExpectedVersion() {
        store.create(plan("pro", PlanStatus.ACTIVE, 1), version("pro", 1, 5));

        assertThat(store.addVersion(version("pro", 2, 10), 1)).isTrue();
        assertThat(store.addVersion(version("pro", 3, 20), 1)).as("someone else moved it meanwhile").isFalse();
        assertThat(store.addVersion(version("pro", 2, 30), 2)).as("version 2 exists already").isFalse();

        assertThat(store.find("pro").orElseThrow().currentVersion()).isEqualTo(2);
        assertThat(store.versions("pro")).extracting(PlanVersion::version).containsExactly(2, 1);
        assertThat(store.findVersion("pro", 3)).isEmpty();
    }

    @Test
    void plansAreListedByCodeAndTheirStatusCanChange() {
        store.create(plan("team", PlanStatus.DRAFT, 1), version("team", 1, 0));
        store.create(plan("basic", PlanStatus.ACTIVE, 1), version("basic", 1, 1));

        assertThat(store.setStatus("team", PlanStatus.ARCHIVED)).isTrue();
        assertThat(store.setStatus("missing", PlanStatus.ACTIVE)).isFalse();

        assertThat(store.list()).extracting(p -> p.code() + ":" + p.status())
                .containsExactly("basic:ACTIVE", "team:ARCHIVED");
        assertThat(store.find("missing")).isEmpty();
    }

    @Test
    void withoutATransactionManagerTheWritesStillHappen() {
        JdbcPlanStore plain = new JdbcPlanStore(db.jdbc, null, new ObjectMapper());

        assertThat(plain.create(plan("free", PlanStatus.ACTIVE, 1), new PlanVersion("free", 1,
                dev.tsk.auth.subscription.support.Plans.limits("free", 1, 0), null, null, java.time.Instant.EPOCH))).isTrue();
        assertThat(plain.addVersion(version("free", 2, 2), 7)).isFalse();
        assertThat(plain.findVersion("free", 1).orElseThrow().isFree()).isTrue();
    }

    @Test
    void storedJsonThatCannotBeReadIsReportedClearly() {
        store.create(plan("pro", PlanStatus.ACTIVE, 1), version("pro", 1, 5));
        db.jdbc.update("UPDATE tsk_auth_plan_version SET limits = 'not json' WHERE code = 'pro'");
        assertThatThrownBy(() -> store.findVersion("pro", 1)).hasMessageContaining("limits are not valid JSON");

        db.jdbc.update("UPDATE tsk_auth_plan_version SET limits = '{\"id\":\"pro\",\"name\":\"Pro\"}', prices = '{' WHERE code = 'pro'");
        assertThatThrownBy(() -> store.findVersion("pro", 1)).hasMessageContaining("prices are not valid JSON");

        db.jdbc.update("UPDATE tsk_auth_plan_version SET prices = ' ' WHERE code = 'pro'");
        assertThat(store.findVersion("pro", 1).orElseThrow().prices()).isEmpty();
        assertThat(JdbcPlanStore.ts(null)).isNull();
    }
}
