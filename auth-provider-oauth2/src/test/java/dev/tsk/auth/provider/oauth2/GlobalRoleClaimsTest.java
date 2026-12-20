package dev.tsk.auth.provider.oauth2;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class GlobalRoleClaimsTest {

    @Test
    void globalRolesGiveEachPermissionOnce() {
        RelationshipPort rel = mock(RelationshipPort.class);
        Set<Relationship> grants = new LinkedHashSet<>(List.of(
                new Relationship("RL1", PrincipalRef.user("u1"), ResourceRef.global(), "admin", null, null, null, null),
                new Relationship("RL2", PrincipalRef.user("u1"), ResourceRef.global(), "billing", null, null, null, null)));
        when(rel.findBySubjectAndResource(PrincipalRef.user("u1"), ResourceRef.global())).thenReturn(grants);
        RolePermissionPort perms = mock(RolePermissionPort.class);
        when(perms.permissionsForRole("admin")).thenReturn(Set.of(Permission.parse("plan:write")));
        when(perms.permissionsForRole("billing")).thenReturn(Set.of(Permission.parse("plan:write")));

        GlobalRoleClaims claims = GlobalRoleClaims.of("u1", rel, perms);

        assertThat(claims.role()).isEqualTo("admin");
        assertThat(claims.roles()).containsExactly("admin", "billing");
        assertThat(claims.permissions()).containsExactly("plan:write");
    }

    @Test
    void withoutTheAuthorizationPortsThereAreNoClaims() {
        assertThat(GlobalRoleClaims.of("u1", null, null)).isEqualTo(new GlobalRoleClaims(null, List.of(), List.of()));
        assertThat(GlobalRoleClaims.of("u1", mock(RelationshipPort.class), null).roles()).isEmpty();
    }
}
