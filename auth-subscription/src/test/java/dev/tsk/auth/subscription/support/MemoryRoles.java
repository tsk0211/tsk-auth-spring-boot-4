package dev.tsk.auth.subscription.support;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/** Roles, their permissions and who holds them system-wide, in memory. */
public final class MemoryRoles implements RolePermissionPort, RelationshipPort {

    private final Map<String, Set<Permission>> roles = new HashMap<>();
    private final List<Relationship> held = new ArrayList<>();

    public MemoryRoles role(String name, String... permissions) {
        defineRole(name);
        for (String p : permissions) assign(name, Permission.parse(p));
        return this;
    }

    public MemoryRoles holds(String userId, String role) {
        return holds(PrincipalRef.user(userId), role, Relationship.EFFECT_ALLOW, Relationship.STATUS_ACTIVE);
    }

    public MemoryRoles holds(PrincipalRef who, String role, String effect, String status) {
        held.add(new Relationship("r" + held.size(), who, ResourceRef.global(), role, Instant.EPOCH, "test", effect, status));
        return this;
    }

    @Override public Set<String> allRoles() { return new LinkedHashSet<>(roles.keySet()); }
    @Override public Set<Permission> allPermissions() { return roles.values().stream().flatMap(Set::stream).collect(Collectors.toSet()); }
    @Override public Set<Permission> permissionsForRole(String role) { return Set.copyOf(roles.getOrDefault(role, Set.of())); }
    @Override public void defineRole(String role) { roles.computeIfAbsent(role, r -> new LinkedHashSet<>()); }
    @Override public void assign(String role, Permission permission) {
        if (!roles.containsKey(role)) throw new IllegalStateException("unknown role " + role);
        roles.get(role).add(permission);
    }
    @Override public void revoke(String role, Permission permission) { roles.getOrDefault(role, new LinkedHashSet<>()).remove(permission); }

    @Override public Relationship grant(PrincipalRef subject, ResourceRef resource, String role, String grantedBy) {
        Relationship r = new Relationship("r" + held.size(), subject, resource, role, Instant.EPOCH, grantedBy, null, null);
        held.add(r);
        return r;
    }
    @Override public void revoke(String id) { held.removeIf(r -> r.id().equals(id)); }
    @Override public Set<Relationship> findBySubject(PrincipalRef subject) { return filter(r -> r.subject().equals(subject)); }
    @Override public Set<Relationship> findBySubjectAndResource(PrincipalRef subject, ResourceRef resource) {
        return filter(r -> r.subject().equals(subject) && r.resource().equals(resource));
    }
    @Override public Set<Relationship> findByResourceAndRole(ResourceRef resource, String role) {
        return filter(r -> r.resource().equals(resource) && r.role().equals(role));
    }

    private Set<Relationship> filter(java.util.function.Predicate<Relationship> p) {
        return held.stream().filter(p).collect(Collectors.toCollection(LinkedHashSet::new));
    }
}
