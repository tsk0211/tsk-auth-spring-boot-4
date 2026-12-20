package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoPermission;
import dev.tsk.auth.adapter.mongo.entity.MongoRole;
import dev.tsk.auth.adapter.mongo.entity.MongoRolePermission;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Query;

import java.util.LinkedHashSet;
import java.util.Set;

import static org.springframework.data.mongodb.core.query.Criteria.where;

/**
 * {@link RolePermissionPort} backed by the module-owned {@code tsk_auth_role} /
 * {@code tsk_auth_permission} / {@code tsk_auth_role_permission} collections.
 *
 * Mongo has no foreign keys, so the JPA schema's role/permission references are enforced here:
 * {@link #assign} defines the role and the permission before linking them. Every "define if
 * absent" is an exists-check plus insert that swallows DuplicateKeyException, so it stays
 * idempotent under a concurrent insert once the unique indexes exist.
 */
public class MongoRolePermissionStore implements RolePermissionPort {

    private final MongoTemplate mongo;

    public MongoRolePermissionStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public Set<String> allRoles() {
        Set<String> roles = new LinkedHashSet<>();
        for (MongoRole r : mongo.find(new Query().with(Sort.by("name")), MongoRole.class)) roles.add(r.name());
        return roles;
    }

    @Override
    public Set<Permission> allPermissions() {
        Set<Permission> perms = new LinkedHashSet<>();
        for (MongoPermission p : mongo.find(new Query().with(Sort.by("resource", "action")), MongoPermission.class)) {
            perms.add(new Permission(p.resource(), p.action()));
        }
        return perms;
    }

    @Override
    public Set<Permission> permissionsForRole(String role) {
        if (role == null || role.isBlank()) return Set.of();
        Set<Permission> perms = new LinkedHashSet<>();
        for (MongoRolePermission rp : mongo.find(Query.query(where("role").is(role)), MongoRolePermission.class)) {
            perms.add(new Permission(rp.resource(), rp.action()));
        }
        return perms;
    }

    @Override
    public void defineRole(String role) {
        dev.tsk.auth.core.authz.rbac.RoleNames.requireValid(role);
        if (mongo.exists(Query.query(where("name").is(role)), MongoRole.class)) return;
        try {
            mongo.insert(new MongoRole(role));
        } catch (DuplicateKeyException ignored) {
            // concurrent definition — already defined, which is all this method promises
        }
    }

    @Override
    public void assign(String role, Permission permission) {
        defineRole(role);
        ensurePermissionDefined(permission);
        Query link = linkQuery(role, permission);
        if (mongo.exists(link, MongoRolePermission.class)) return;
        try {
            mongo.insert(new MongoRolePermission(null, role, permission.resource(), permission.action()));
        } catch (DuplicateKeyException ignored) {
            // concurrent assignment
        }
    }

    @Override
    public void revoke(String role, Permission permission) {
        mongo.remove(linkQuery(role, permission), MongoRolePermission.class);
    }

    private void ensurePermissionDefined(Permission permission) {
        Query q = Query.query(where("resource").is(permission.resource()).and("action").is(permission.action()));
        if (mongo.exists(q, MongoPermission.class)) return;
        try {
            mongo.insert(new MongoPermission(null, permission.resource(), permission.action()));
        } catch (DuplicateKeyException ignored) {
            // concurrent definition
        }
    }

    private static Query linkQuery(String role, Permission permission) {
        return Query.query(where("role").is(role)
                .and("resource").is(permission.resource())
                .and("action").is(permission.action()));
    }
}
