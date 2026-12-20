package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.core.authz.rbac.Permission;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class JpaRolePermissionStoreTest extends RbacJpaTestSupport {

    @Test
    void seededBuiltInRolesResolveToTheirBackfilledPermissions() {
        JpaRolePermissionStore store = new JpaRolePermissionStore(em);
        assertThat(store.allRoles()).contains("OWNER", "ADMIN", "USER", "VISITOR");
        assertThat(store.permissionsForRole("VISITOR"))
                .containsExactlyInAnyOrder(new Permission("account", "read"), new Permission("data", "read"));
    }

    @Test
    void unknownRoleGrantsNothing() {
        JpaRolePermissionStore store = new JpaRolePermissionStore(em);
        assertThat(store.permissionsForRole("NOPE")).isEmpty();
    }

    @Test
    void assignAndRevokePersist() {
        JpaRolePermissionStore store = new JpaRolePermissionStore(em);
        Permission projectRead = new Permission("project", "read");

        inTransaction(() -> store.assign("PROJECT_VIEWER", projectRead));
        assertThat(store.permissionsForRole("PROJECT_VIEWER")).containsExactly(projectRead);
        assertThat(store.allRoles()).contains("PROJECT_VIEWER");

        inTransaction(() -> store.revoke("PROJECT_VIEWER", projectRead));
        assertThat(store.permissionsForRole("PROJECT_VIEWER")).isEmpty();
    }

    @Test
    void assigningTwiceIsIdempotent() {
        JpaRolePermissionStore store = new JpaRolePermissionStore(em);
        Permission projectRead = new Permission("project", "read");
        inTransaction(() -> {
            store.assign("PROJECT_VIEWER", projectRead);
            store.assign("PROJECT_VIEWER", projectRead);
        });
        assertThat(store.permissionsForRole("PROJECT_VIEWER")).containsExactly(projectRead);
    }

    @Test
    void aRoleNameThatWouldBreakTheCachesOrHeadersIsRefusedEvenWhenDefinedInCode() {
        JpaRolePermissionStore store = new JpaRolePermissionStore(em);

        org.assertj.core.api.Assertions.assertThatThrownBy(() -> store.defineRole("TOOL:run"))
                .isInstanceOf(IllegalArgumentException.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> store.assign("A,B", new Permission("project", "read")))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(store.allRoles()).doesNotContain("TOOL:run", "A,B");
    }
}
