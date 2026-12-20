package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import jakarta.persistence.EntityManager;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * {@link RolePermissionPort} backed by the module-owned {@code tsk_auth_role}/
 * {@code tsk_auth_permission}/{@code tsk_auth_role_permission} tables. Native SQL keeps it
 * portable across Postgres and H2 with no extra JPA entity to scan, matching the rest of this
 * adapter's RBAC-storage style.
 */
public class JpaRolePermissionStore implements RolePermissionPort {

    private final EntityManager em;

    public JpaRolePermissionStore(EntityManager em) {
        this.em = em;
    }

    @Override
    @Transactional(readOnly = true)
    public Set<String> allRoles() {
        List<?> rows = em.createNativeQuery("SELECT name FROM tsk_auth_role ORDER BY name").getResultList();
        Set<String> roles = new LinkedHashSet<>();
        for (Object r : rows) if (r != null) roles.add(r.toString());
        return roles;
    }

    @Override
    @Transactional(readOnly = true)
    @SuppressWarnings("unchecked")
    public Set<Permission> allPermissions() {
        List<Object[]> rows = em.createNativeQuery(
                "SELECT resource, action FROM tsk_auth_permission ORDER BY resource, action").getResultList();
        Set<Permission> perms = new LinkedHashSet<>();
        for (Object[] row : rows) perms.add(new Permission((String) row[0], (String) row[1]));
        return perms;
    }

    @Override
    @Transactional(readOnly = true)
    @SuppressWarnings("unchecked")
    public Set<Permission> permissionsForRole(String role) {
        if (role == null || role.isBlank()) return Set.of();
        List<Object[]> rows = em.createNativeQuery(
                "SELECT resource, action FROM tsk_auth_role_permission WHERE role = ?1")
                .setParameter(1, role)
                .getResultList();
        Set<Permission> perms = new LinkedHashSet<>();
        for (Object[] row : rows) perms.add(new Permission((String) row[0], (String) row[1]));
        return perms;
    }

    @Override
    @Transactional
    public void defineRole(String role) {
        dev.tsk.auth.core.authz.rbac.RoleNames.requireValid(role);
        Object exists = em.createNativeQuery("SELECT COUNT(*) FROM tsk_auth_role WHERE name = ?1")
                .setParameter(1, role)
                .getSingleResult();
        if (((Number) exists).longValue() == 0) {
            em.createNativeQuery("INSERT INTO tsk_auth_role (name) VALUES (?1)")
                    .setParameter(1, role)
                    .executeUpdate();
        }
    }

    @Override
    @Transactional
    public void assign(String role, Permission permission) {
        defineRole(role);
        ensurePermissionDefined(permission);
        Object exists = em.createNativeQuery(
                "SELECT COUNT(*) FROM tsk_auth_role_permission WHERE role = ?1 AND resource = ?2 AND action = ?3")
                .setParameter(1, role)
                .setParameter(2, permission.resource())
                .setParameter(3, permission.action())
                .getSingleResult();
        if (((Number) exists).longValue() == 0) {
            em.createNativeQuery(
                    "INSERT INTO tsk_auth_role_permission (role, resource, action) VALUES (?1, ?2, ?3)")
                    .setParameter(1, role)
                    .setParameter(2, permission.resource())
                    .setParameter(3, permission.action())
                    .executeUpdate();
        }
    }

    @Override
    @Transactional
    public void revoke(String role, Permission permission) {
        em.createNativeQuery(
                "DELETE FROM tsk_auth_role_permission WHERE role = ?1 AND resource = ?2 AND action = ?3")
                .setParameter(1, role)
                .setParameter(2, permission.resource())
                .setParameter(3, permission.action())
                .executeUpdate();
    }

    private void ensurePermissionDefined(Permission permission) {
        Object exists = em.createNativeQuery(
                "SELECT COUNT(*) FROM tsk_auth_permission WHERE resource = ?1 AND action = ?2")
                .setParameter(1, permission.resource())
                .setParameter(2, permission.action())
                .getSingleResult();
        if (((Number) exists).longValue() == 0) {
            em.createNativeQuery("INSERT INTO tsk_auth_permission (resource, action) VALUES (?1, ?2)")
                    .setParameter(1, permission.resource())
                    .setParameter(2, permission.action())
                    .executeUpdate();
        }
    }
}
