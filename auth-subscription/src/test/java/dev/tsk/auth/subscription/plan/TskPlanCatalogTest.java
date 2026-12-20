package dev.tsk.auth.subscription.plan;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.subscription.store.JdbcPlanStore;
import dev.tsk.auth.subscription.support.SubscriptionDb;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;

import static dev.tsk.auth.subscription.support.Plans.plan;
import static dev.tsk.auth.subscription.support.Plans.version;
import static org.assertj.core.api.Assertions.assertThat;

class TskPlanCatalogTest {

    private final SubscriptionDb db = new SubscriptionDb();
    private final JdbcPlanStore store = new JdbcPlanStore(db.jdbc, db.tx, new ObjectMapper());
    private final AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-01T00:00:00Z"));
    private final Clock clock = new Clock() {
        @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now.get(); }
    };
    private final TskPlanCatalog catalog = new TskPlanCatalog(store, Duration.ofMinutes(1), clock);

    @Test
    void thePlanListIsCachedUntilTheTtlPassesOrARefresh() {
        store.create(plan("pro", PlanStatus.ACTIVE, 1), version("pro", 1, 5));
        assertThat(catalog.plans()).extracting(p -> p.code()).containsExactly("pro");

        store.create(plan("team", PlanStatus.ACTIVE, 1), version("team", 1, 9));
        assertThat(catalog.plans()).as("still cached").hasSize(1);

        now.set(now.get().plusSeconds(60));
        assertThat(catalog.plans()).as("ttl passed").hasSize(2);

        store.setStatus("team", PlanStatus.ARCHIVED);
        catalog.refresh();
        assertThat(catalog.plan("team").orElseThrow().status()).isEqualTo(PlanStatus.ARCHIVED);
    }

    @Test
    void theCurrentVersionFollowsThePlanAndVersionsAreKept() {
        store.create(plan("pro", PlanStatus.ACTIVE, 1), version("pro", 1, 5));
        assertThat(catalog.current("pro").orElseThrow().limits().getMaxSessions()).isEqualTo(5);

        store.addVersion(version("pro", 2, 8), 1);
        catalog.refresh();
        assertThat(catalog.current("pro").orElseThrow().version()).isEqualTo(2);

        db.jdbc.update("DELETE FROM tsk_auth_plan_version WHERE version = 1");
        assertThat(catalog.version("pro", 1)).as("versions never change, so a read one is kept").isPresent();
        assertThat(catalog.version("pro", 7)).isEmpty();
    }

    @Test
    void missingCodesOrVersionsFindNothing() {
        assertThat(catalog.plan(null)).isEmpty();
        assertThat(catalog.plan("none")).isEmpty();
        assertThat(catalog.current("none")).isEmpty();
        assertThat(catalog.version(null, 1)).isEmpty();
        assertThat(catalog.version("pro", 0)).isEmpty();
        assertThat(new TskPlanCatalog(store, null, clock).plans()).isEmpty();
    }
}
