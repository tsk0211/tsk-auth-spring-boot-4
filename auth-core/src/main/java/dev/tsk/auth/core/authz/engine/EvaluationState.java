package dev.tsk.auth.core.authz.engine;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rebac.Relationship;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * Mutable accumulator threaded through the {@link AuthorizationRule} pipeline for a single
 * {@link PolicyEngine#authorize(AuthorizationContext)} call — avoids re-querying ports once a rule
 * has already resolved something a later rule also needs.
 */
public final class EvaluationState {

    private final Set<Permission> grantedPermissions = new LinkedHashSet<>();
    private final Set<Permission> deniedPermissions = new LinkedHashSet<>();
    private final Set<Relationship> matchedRelationships = new LinkedHashSet<>();
    private final Map<Permission, Set<Relationship>> grantingRelationships = new LinkedHashMap<>();
    private final Map<Permission, Set<Relationship>> denyingRelationships = new LinkedHashMap<>();

    /** Permissions granted so far by upstream rules in this evaluation. */
    public Set<Permission> grantedPermissions() {
        return grantedPermissions;
    }

    /** @deprecated use {@link #grant(Permission, Relationship)} so ABAC can scope conditions to the granting relationship. */
    @Deprecated
    public void grant(Permission permission) {
        grantedPermissions.add(permission);
    }

    /** Records that {@code relationship}'s role grants {@code permission} (exact permission as held by the role, may be a wildcard). */
    public void grant(Permission permission, Relationship relationship) {
        grantedPermissions.add(permission);
        grantingRelationships.computeIfAbsent(permission, p -> new LinkedHashSet<>()).add(relationship);
    }

    /** Relationships that were found to apply (directly or via scope-hierarchy walk) — includes relationships that did not end up granting the requested permission. */
    public Set<Relationship> matchedRelationships() {
        return matchedRelationships;
    }

    public void addMatchedRelationship(Relationship relationship) {
        matchedRelationships.add(relationship);
    }

    /** Whether the accumulated grants cover the requested permission (exact or wildcard match). */
    public boolean grants(Permission requested) {
        for (Permission granted : grantedPermissions) {
            if (granted.matches(requested)) {
                return true;
            }
        }
        return false;
    }

    /**
     * The relationships whose role actually granted a permission covering {@code requested}
     * (exact match or wildcard) — the set {@link dev.tsk.auth.core.authz.engine.rule.AbacConditionRule}
     * must scope condition checks to, rather than every relationship matched during the hierarchy walk.
     */
    public Set<Relationship> grantorsFor(Permission requested) {
        return matchingRelationships(grantingRelationships, requested);
    }

    /** Records that {@code relationship}'s role explicitly DENIES {@code permission} — see {@link Relationship#EFFECT_DENY}. */
    public void deny(Permission permission, Relationship relationship) {
        deniedPermissions.add(permission);
        denyingRelationships.computeIfAbsent(permission, p -> new LinkedHashSet<>()).add(relationship);
    }

    /**
     * Whether an applicable explicit DENY assignment covers {@code requested} (exact or wildcard
     * match). Per the engine's evaluation order, an applicable DENY always wins over an applicable
     * ALLOW, regardless of which rule ran first or the order relationships were fetched in.
     */
    public boolean isDenied(Permission requested) {
        for (Permission denied : deniedPermissions) {
            if (denied.matches(requested)) {
                return true;
            }
        }
        return false;
    }

    /** The relationships whose role explicitly denied a permission covering {@code requested}. */
    public Set<Relationship> denyingRelationshipsFor(Permission requested) {
        return matchingRelationships(denyingRelationships, requested);
    }

    private static Set<Relationship> matchingRelationships(Map<Permission, Set<Relationship>> byPermission, Permission requested) {
        Set<Relationship> out = new LinkedHashSet<>();
        for (Map.Entry<Permission, Set<Relationship>> entry : byPermission.entrySet()) {
            if (entry.getKey().matches(requested)) {
                out.addAll(entry.getValue());
            }
        }
        return out;
    }
}
