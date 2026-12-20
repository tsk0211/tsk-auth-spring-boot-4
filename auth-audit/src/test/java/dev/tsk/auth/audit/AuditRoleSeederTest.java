package dev.tsk.auth.audit;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

import java.util.Set;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The AUDITOR role appears once, only with this module, and what an operator later does to it stays done. */
class AuditRoleSeederTest {

    @SuppressWarnings("unchecked")
    private static ObjectProvider<RolePermissionPort> provider(RolePermissionPort port) {
        ObjectProvider<RolePermissionPort> p = mock(ObjectProvider.class);
        when(p.getIfAvailable()).thenReturn(port);
        return p;
    }

    @Test
    void theFirstRunCreatesTheAuditorAndLetsTheOwnerExport() {
        RolePermissionPort port = mock(RolePermissionPort.class);
        when(port.allRoles()).thenReturn(Set.of("OWNER", "ADMIN", "USER", "VISITOR"));

        new AuditRoleSeeder(provider(port)).afterSingletonsInstantiated();

        verify(port).assign("AUDITOR", new Permission("system", "audit"));
        verify(port).assign("AUDITOR", new Permission("system", "audit-export"));
        verify(port).assign("AUDITOR", new Permission("identity", "user-read"));
        verify(port).assign("OWNER", new Permission("system", "audit-export"));
        // and nobody else gets the export: in particular not the ADMIN
        verify(port, never()).assign(eq("ADMIN"), any());
    }

    @Test
    void anExistingAuditorRoleIsLeftAloneSoLaterEditsSurviveARestart() {
        RolePermissionPort port = mock(RolePermissionPort.class);
        when(port.allRoles()).thenReturn(Set.of("OWNER", "AUDITOR"));

        new AuditRoleSeeder(provider(port)).afterSingletonsInstantiated();

        verify(port, never()).assign(anyString(), any());
    }

    @Test
    void withoutARoleStoreOrWithAFailingOneStartUpGoesOn() {
        org.junit.jupiter.api.Assertions.assertDoesNotThrow(() -> new AuditRoleSeeder(provider(null)).afterSingletonsInstantiated());

        RolePermissionPort broken = mock(RolePermissionPort.class);
        doThrow(new IllegalStateException("db down")).when(broken).allRoles();
        org.junit.jupiter.api.Assertions.assertDoesNotThrow(() -> new AuditRoleSeeder(provider(broken)).afterSingletonsInstantiated());
    }
}
