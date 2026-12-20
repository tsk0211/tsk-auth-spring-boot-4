package dev.tsk.auth.subscription.plan;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.port.PlanStore;
import dev.tsk.auth.subscription.support.MemoryRoles;
import dev.tsk.auth.subscription.support.StoreFixture;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** What happens once at start: the free plan is made sure of and plan:write is handed out. */
class StartupTest {

    private final StoreFixture f = new StoreFixture();

    @Test
    void aMissingFreePlanIsCreatedActiveFreeAndUnlimited() {
        new TskFreePlan(f.plans, f.catalog, "starter", f.clock).afterSingletonsInstantiated();

        var plan = f.catalog.plan("starter").orElseThrow();
        assertThat(plan.status()).isEqualTo(PlanStatus.ACTIVE);
        var v = f.catalog.current("starter").orElseThrow();
        assertThat(v.isFree()).isTrue();
        assertThat(v.limits().getMaxSessions()).isZero();
        assertThat(v.limits().getName()).isEqualTo("Free");
        assertThat(v.createdBy()).isEqualTo("system");
    }

    @Test
    void anExistingFreePlanIsLeftAsItIsAndAStoreErrorIsOnlyLogged() {
        int before = f.plans.versions("free").size();
        new TskFreePlan(f.plans, f.catalog, "free", f.clock).afterSingletonsInstantiated();
        assertThat(f.plans.versions("free")).hasSize(before);

        PlanStore broken = mock(PlanStore.class);
        when(broken.find(anyString())).thenThrow(new IllegalStateException("db down"));
        new TskFreePlan(broken, f.catalog, "free", f.clock).afterSingletonsInstantiated();
    }

    @Test
    void theConfiguredRolesGetPlanWriteOnce() {
        MemoryRoles roles = new MemoryRoles().role("OWNER", "plan:write").role("ADMIN");

        new TskPlanPermissions(roles, Arrays.asList("OWNER", "ADMIN", "MISSING", " ", null)).afterSingletonsInstantiated();

        assertThat(roles.permissionsForRole("ADMIN")).containsExactly(Permission.parse("plan:write"));
        assertThat(roles.permissionsForRole("OWNER")).containsExactly(Permission.parse("plan:write"));
        assertThat(roles.allRoles()).doesNotContain("MISSING");
        new TskPlanPermissions(roles, null).afterSingletonsInstantiated();
    }
}
