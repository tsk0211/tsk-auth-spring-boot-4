package dev.tsk.auth.subscription.entitle;

import dev.tsk.auth.core.model.PlanRecord;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.model.SubscriptionPlan;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.subscription.TskSubscriptionService;
import dev.tsk.auth.subscription.enforce.EnforcementMode;
import dev.tsk.auth.subscription.enforce.EnforcementModeSource;
import dev.tsk.auth.subscription.enforce.TskEnforcementPolicy;
import dev.tsk.auth.subscription.support.Plans;
import dev.tsk.auth.subscription.support.StoreFixture;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static dev.tsk.auth.subscription.support.StoreFixture.NOW;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class TskEntitlementsTest {

    private final StoreFixture f = new StoreFixture();
    private EnforcementMode mode = EnforcementMode.ENFORCE;
    private final EnforcementModeSource modes = new EnforcementModeSource() {
        @Override public EnforcementMode current() { return mode; }
        @Override public void override(EnforcementMode m, String actor) { mode = m; }
        @Override public boolean overridable() { return true; }
    };
    private final TskSubscriptionService port = new TskSubscriptionService(f.subscriptions, f.catalog,
            new TskEnforcementPolicy(Duration.ofDays(1), "free"), modes, null, f.clock);
    private final TskEntitlements entitlements = new TskEntitlements(port, port, f.catalog, modes, "free");

    private void gold() {
        SubscriptionPlan limits = Plans.limits("gold", 5, 5);
        limits.setFeatures(List.of("export", "sso"));
        limits.setQuotas(Map.of("api-calls", 1000L));
        f.plans.create(new PlanRecord("gold", PlanStatus.ACTIVE, 1, NOW), new PlanVersion("gold", 1, limits, List.of(), "a", NOW));
        f.catalog.refresh();
        f.updater(null).apply(SubscriptionChange.forUser("u1").plan("gold").status(Status.ACTIVE).periodEnd(NOW.plus(Duration.ofDays(30))).build());
    }

    @Test
    void theUsersPlanGrantsItsFeaturesAndQuotas() {
        gold();

        assertThat(entitlements.has("u1", "export")).isTrue();
        assertThat(entitlements.has("u1", "audit")).isFalse();
        assertThat(entitlements.quota("u1", "api-calls")).isEqualTo(1000);
        assertThat(entitlements.quota("u1", "storage")).isZero();
        assertThat(entitlements.permits("u1", "export")).isTrue();
        assertThat(entitlements.permits("u1", "audit")).isFalse();
    }

    @Test
    void aSubscriptionThatRanOutGetsTheFreePlan() {
        gold();
        f.clock.set(NOW.plus(Duration.ofDays(40)));   // expired, past the 1 day grace

        assertThat(entitlements.has("u1", "export")).isFalse();
        assertThat(entitlements.plan("u1").orElseThrow().getId()).isEqualTo("free");
    }

    @Test
    void warnAndOffModesLetEveryoneUseEveryFeature() {
        mode = EnforcementMode.WARN;
        assertThat(entitlements.permits("u2", "sso")).isTrue();
        mode = EnforcementMode.OFF;
        assertThat(entitlements.permits("u2", "sso")).isTrue();
        assertThat(entitlements.has("u2", "sso")).isFalse();
    }

    @Test
    void aFreePlanThatCannotBeReadGrantsNothing() {
        PlanCatalog broken = mock(PlanCatalog.class);
        when(broken.current(anyString())).thenThrow(new IllegalStateException("db down"));
        TskEntitlements e = new TskEntitlements(port, info -> Optional.empty(), broken, modes, "free");

        assertThat(e.plan("u9")).isEmpty();
        assertThat(e.quota("u9", "x")).isZero();
        assertThat(e.has("u9", "x")).isFalse();
    }
}
