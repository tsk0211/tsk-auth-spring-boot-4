package dev.tsk.auth.subscription;

import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.SubscriptionStore;
import dev.tsk.auth.subscription.enforce.EnforcementMode;
import dev.tsk.auth.subscription.enforce.EnforcementModeSource;
import dev.tsk.auth.subscription.enforce.PlanChangePolicy;
import dev.tsk.auth.subscription.enforce.TskEnforcementPolicy;
import dev.tsk.auth.subscription.support.StoreFixture;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static dev.tsk.auth.subscription.support.StoreFixture.NOW;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class TskSubscriptionServiceTest {

    private final StoreFixture f = new StoreFixture();
    private EnforcementMode mode = EnforcementMode.ENFORCE;
    private final EnforcementModeSource modes = new EnforcementModeSource() {
        @Override public EnforcementMode current() { return mode; }
        @Override public void override(EnforcementMode m, String actor) { mode = m; }
        @Override public boolean overridable() { return true; }
    };
    private final TskEnforcementPolicy policy = new TskEnforcementPolicy(Duration.ofDays(3), "free");

    private TskSubscriptionService service(PlanChangePolicy planChange) {
        return new TskSubscriptionService(f.subscriptions, f.catalog, policy, modes, planChange, f.clock);
    }

    private void subscribe(String plan) {
        f.updater(PlanChangePolicy.KEEP_VERSION).apply(SubscriptionChange.forUser("u1").plan(plan)
                .periodEnd(NOW.plus(Duration.ofDays(30))).build());
    }

    @Test
    void theLimitsOfThePlanVersionTheUserIsOnAreApplied() {
        subscribe("pro");   // pro v2: 10 sessions, 2 api keys
        TskSubscriptionService service = service(null);

        SubscriptionInfo info = service.getForUser("u1");
        assertThat(info.getPlanId()).isEqualTo("pro");
        assertThat(info.getPlanVersion()).isEqualTo(2);
        assertThat(service.canCreateSession("u1", 9)).isTrue();
        assertThat(service.canCreateSession("u1", 10)).isFalse();
        assertThat(service.maxApiKeys("u1")).hasValue(2);
    }

    @Test
    void keepVersionUsesTheStoredVersionAndImmediateTheCurrentOne() {
        subscribe("pro");
        f.db.jdbc.update("UPDATE tsk_auth_subscription SET plan_version = 1");   // pro v1: 3 sessions

        assertThat(service(PlanChangePolicy.KEEP_VERSION).canCreateSession("u1", 3)).isFalse();
        assertThat(service(PlanChangePolicy.ON_RENEWAL).maxApiKeys("u1")).hasValue(1);
        assertThat(service(PlanChangePolicy.IMMEDIATE).canCreateSession("u1", 3)).isTrue();
    }

    @Test
    void inWarnModeLimitsAreReportedButNothingIsRefused() {
        subscribe("basic");   // 1 session
        mode = EnforcementMode.WARN;
        f.clock.set(NOW.plus(Duration.ofDays(31)));   // past due, within grace

        TskSubscriptionService service = service(null);
        SubscriptionInfo info = service.getForUser("u1");
        assertThat(info.getWarning()).isEqualTo("PAST_DUE");
        assertThat(service.canCreateSession("u1", 5)).isTrue();
        assertThat(service.maxApiKeys("u1")).as("not enforced, so no limit").isEmpty();

        mode = EnforcementMode.OFF;
        assertThat(service.canCreateSession("u1", 5)).isTrue();
    }

    @Test
    void aUserWithoutASubscriptionIsOnTheFreePlan() {
        TskSubscriptionService service = service(null);

        SubscriptionInfo info = service.getForUser("nobody");
        assertThat(info.getStatus()).isEqualTo(Status.ACTIVE);
        assertThat(info.getPlanId()).isEqualTo("free");
        assertThat(service.canCreateSession("nobody", 1)).isTrue();
        assertThat(service.canCreateSession("nobody", 2)).as("free allows 2 sessions").isFalse();
        assertThat(service.maxApiKeys("nobody")).hasValue(0);
        assertThat(service.limitsFor(null)).isEmpty();
        assertThat(service.limitsFor(new SubscriptionInfo("x", null, Status.NONE, null))).isEmpty();
    }

    @Test
    void storesThatFailLetTheUserIn() {
        SubscriptionStore broken = mock(SubscriptionStore.class);
        when(broken.find(anyString())).thenThrow(new IllegalStateException("db down"));
        TskSubscriptionService service = new TskSubscriptionService(broken, f.catalog, policy, modes, null, f.clock);

        SubscriptionInfo info = service.getForUser("u1");
        assertThat(info.getStatus()).isEqualTo(Status.NONE);
        assertThat(info.isEnforced()).isFalse();
        assertThat(info.isLoginAllowed()).isTrue();

        PlanCatalog brokenPlans = mock(PlanCatalog.class);
        when(brokenPlans.version(anyString(), anyInt())).thenThrow(new IllegalStateException("db down"));
        subscribe("pro");
        assertThat(new TskSubscriptionService(f.subscriptions, brokenPlans, policy, modes, null, f.clock)
                .canCreateSession("u1", 1_000)).isTrue();
    }
}
