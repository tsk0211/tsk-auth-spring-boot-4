package dev.tsk.auth.subscription.plan;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.BillingInterval;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.subscription.store.JdbcPlanStore;
import dev.tsk.auth.subscription.support.FixedClock;
import dev.tsk.auth.subscription.support.RecordingAudit;
import dev.tsk.auth.subscription.support.SubscriptionDb;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.NoSuchElementException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskPlanAdminTest {

    private static final Instant NOW = Instant.parse("2026-12-19T00:00:00Z");

    private final SubscriptionDb db = new SubscriptionDb();
    private final JdbcPlanStore store = new JdbcPlanStore(db.jdbc, db.tx, new ObjectMapper());
    private final FixedClock clock = new FixedClock(NOW);
    private final TskPlanCatalog catalog = new TskPlanCatalog(store, Duration.ofHours(1), clock);
    private final RecordingAudit audit = new RecordingAudit();
    private final TskPlanAdmin admin = new TskPlanAdmin(store, catalog, audit, null, null, "free", clock);

    static PlanRequest request(String code, String status, List<PlanRequest.Price> prices) {
        return new PlanRequest(code, " Pro ", "PRO", 3, 5, 2, List.of("api_keys"), 100, 512L, "email", prices, status, null, null);
    }

    static PlanRequest.Price inr(long amount) {
        return new PlanRequest.Price("inr", amount, "month", null);
    }

    @Test
    void aNewPlanStartsAsADraftWithItsLimitsAndPricesAndIsAudited() {
        assertThat(catalog.plans()).isEmpty();

        PlanVersion v1 = admin.create(request(" PRO ", null, List.of(inr(49_900))), "owner");

        assertThat(v1.code()).isEqualTo("pro");
        assertThat(v1.limits().getName()).isEqualTo("Pro");
        assertThat(v1.limits().getMaxSessions()).isEqualTo(5);
        assertThat(v1.limits().getStorageMb()).isEqualTo(512);
        assertThat(v1.price("INR").orElseThrow().interval()).isEqualTo(BillingInterval.MONTH);
        assertThat(v1.createdBy()).isEqualTo("owner");
        assertThat(admin.get("pro").status()).isEqualTo(PlanStatus.DRAFT);
        assertThat(catalog.plans()).as("the cache was cleared").hasSize(1);
        assertThat(audit.committed).containsExactly("plan.create plan=pro plan:null->v1 DRAFT by user:owner");
    }

    @Test
    void aPlanCanStartActiveButNotArchivedAndNeedsAValidUniqueCode() {
        admin.create(request("team", "active", null), "owner");
        assertThat(admin.get("team").status()).isEqualTo(PlanStatus.ACTIVE);

        assertThatThrownBy(() -> admin.create(request("team", null, null), "owner")).hasMessage("plan_exists");
        assertThatThrownBy(() -> admin.create(request("old", "ARCHIVED", null), "o")).hasMessageContaining("can't be archived");
        assertThatThrownBy(() -> admin.create(request("x", "gone", null), "o")).hasMessageContaining("DRAFT, ACTIVE or ARCHIVED");
        assertThatThrownBy(() -> admin.create(request("Has Space", null, null), "o")).hasMessageContaining("code must be");
        assertThatThrownBy(() -> admin.create(request(null, null, null), "o")).hasMessageContaining("code must be");
        assertThatThrownBy(() -> admin.create(null, "o")).hasMessage("body is required");
    }

    @Test
    void aNewVersionBecomesCurrentAndTheOldOneStays() {
        admin.create(request("pro", "ACTIVE", null), "owner");
        clock.set(NOW.plusSeconds(60));

        PlanVersion v2 = admin.addVersion("pro", request(null, null, List.of(inr(59_900))), "owner");

        assertThat(v2.version()).isEqualTo(2);
        assertThat(admin.get("pro").currentVersion()).isEqualTo(2);
        assertThat(admin.versions("pro")).extracting(PlanVersion::version).containsExactly(2, 1);
        assertThat(audit.committed).last().isEqualTo("plan.version plan=pro plan:v1->v2 by user:owner");
        assertThatThrownBy(() -> admin.addVersion("pro", null, "o")).hasMessage("body is required");
        assertThatThrownBy(() -> admin.addVersion("none", request(null, null, null), "o"))
                .isInstanceOf(NoSuchElementException.class).hasMessage("unknown_plan");
    }

    @Test
    void aVersionThatLostARaceIsAConflict() {
        admin.create(request("pro", "ACTIVE", null), "owner");
        store.addVersion(TskPlanAdminTest.versionTwo(), 1);
        db.jdbc.update("UPDATE tsk_auth_plan SET current_version = 1");   // the read sees 1, the store has a v2 already

        assertThatThrownBy(() -> admin.addVersion("pro", request(null, null, null), "o")).hasMessage("plan_changed_meanwhile");
    }

    private static PlanVersion versionTwo() {
        return new PlanVersion("pro", 2, request("pro", null, null).toLimits("pro"), List.of(), "x", NOW);
    }

    @Test
    void theStatusCanChangeAndIsAudited() {
        admin.create(request("pro", "ACTIVE", null), "owner");

        assertThat(admin.setStatus("pro", PlanStatus.ARCHIVED, "owner").status()).isEqualTo(PlanStatus.ARCHIVED);
        assertThat(admin.list()).singleElement().satisfies(p -> assertThat(p.status()).isEqualTo(PlanStatus.ARCHIVED));
        assertThat(audit.committed).last().isEqualTo("plan.status plan=pro plan:ACTIVE->ARCHIVED by user:owner");
        assertThatThrownBy(() -> admin.setStatus("pro", null, "o")).hasMessage("status is required");
        assertThatThrownBy(() -> admin.setStatus("none", PlanStatus.ACTIVE, "o")).isInstanceOf(NoSuchElementException.class);
        assertThatThrownBy(() -> admin.versions("none")).isInstanceOf(NoSuchElementException.class);
    }

    @Test
    void withoutAnAuditTrailChangesStillWork() {
        TskPlanAdmin quiet = new TskPlanAdmin(store, catalog, null, null, null, "free", clock);

        quiet.create(request("pro", null, null), "owner");

        assertThat(quiet.get("pro").currentVersion()).isEqualTo(1);
        assertThat(audit.committed).isEmpty();
    }

    @Test
    void theAdminsAreToldAboutEveryChange() {
        List<String> told = new java.util.ArrayList<>();
        TskPlanAdmin admin = new TskPlanAdmin(store, catalog, null, (plan, change, actor) -> told.add(plan + " " + change + " " + actor),
                null, "free", clock);

        admin.create(request("pro", "ACTIVE", null), "owner");
        admin.addVersion("pro", request(null, null, null), "ana");
        admin.setStatus("pro", PlanStatus.ARCHIVED, null);

        assertThat(told).containsExactly("pro v1 ACTIVE owner", "pro v1 -> v2 ana", "pro ACTIVE -> ARCHIVED null");
    }

    @Test
    void recurringPricesAreCreatedAtTheGatewaysFirstAndTheirIdsKept() {
        List<String> registered = new java.util.ArrayList<>();
        TskPlanAdmin admin = new TskPlanAdmin(store, catalog, null, null, new FakeBilling() {
            @Override public java.util.Map<String, String> register(PlanVersion v, dev.tsk.auth.core.model.PlanPrice p) {
                registered.add(v.code() + "@" + v.version() + " " + p.currency());
                return java.util.Map.of("stripe", "price_" + v.version());
            }
        }, "free", clock);

        PlanVersion v1 = admin.create(request("pro", "ACTIVE", List.of(inr(49_900), new PlanRequest.Price("usd", 999L, "one-time", null))), "o");

        assertThat(registered).containsExactly("pro@1 INR");
        assertThat(v1.price("INR").orElseThrow().providerPlanId("stripe")).isEqualTo("price_1");
        assertThat(v1.price("USD").orElseThrow().providerPlanIds()).as("one-time prices stay off the gateways").isEmpty();
        assertThat(store.findVersion("pro", 1).orElseThrow().price("INR").orElseThrow().providerPlanId("stripe")).isEqualTo("price_1");
        assertThat(admin.create(request("solo", null, null), "o").prices()).isEmpty();
    }

    @Test
    void aGatewayThatRefusesStopsTheChangeAndNothingIsSaved() {
        TskPlanAdmin admin = new TskPlanAdmin(store, catalog, null, null, new FakeBilling() {
            @Override public java.util.Map<String, String> register(PlanVersion v, dev.tsk.auth.core.model.PlanPrice p) {
                throw new IllegalStateException("stripe_401");
            }
        }, "free", clock);

        assertThatThrownBy(() -> admin.create(request("pro", null, List.of(inr(100))), "o"))
                .isInstanceOf(IllegalStateException.class).hasMessage("gateway_refused_plan: stripe_401");
        assertThat(store.find("pro")).isEmpty();
    }

    @Test
    void theFreePlanStaysFreeAndActive() {
        admin.create(request("free", "ACTIVE", null), "system");

        assertThatThrownBy(() -> admin.addVersion("free", request(null, null, List.of(inr(100))), "o"))
                .hasMessage("the free plan can't have a price");
        assertThatThrownBy(() -> admin.setStatus("free", PlanStatus.ARCHIVED, "o")).hasMessage("free_plan_stays_active");
        assertThat(admin.setStatus("free", PlanStatus.ACTIVE, "o").status()).isEqualTo(PlanStatus.ACTIVE);
    }

    /** A billing gateway that does nothing, for overriding one method. */
    static class FakeBilling implements dev.tsk.auth.subscription.renewal.BillingGateway {
        @Override public java.util.Map<String, String> register(PlanVersion v, dev.tsk.auth.core.model.PlanPrice p) { return java.util.Map.of(); }
        @Override public Checkout start(String provider, String userId, String plan, String id, String ok, String cancel) { return null; }
        @Override public void changePlan(String provider, String ref, String id, boolean atEnd) { }
        @Override public void cancel(String provider, String ref, boolean atEnd) { }
        @Override public java.util.Optional<java.time.Instant> paidUntil(String provider, String ref) { return java.util.Optional.empty(); }
        @Override public List<String> providers() { return List.of(); }
    }
}
