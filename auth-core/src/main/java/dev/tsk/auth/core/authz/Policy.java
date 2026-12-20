package dev.tsk.auth.core.authz;

import dev.tsk.auth.core.authz.rbac.Permission;

import java.util.List;
import java.util.Set;

/**
 * The stored decision rule combining a {@link Permission} with the ABAC condition expressions
 * that must all hold for a grant of that permission to take effect. When {@link #role()} is
 * non-null the policy applies only to grants made via that specific role; a null role applies the
 * conditions to the permission regardless of which role granted it.
 *
 * Condition expressions are parsed by {@code dev.tsk.auth.core.authz.abac.ConditionRegistry}.
 *
 * Supports lifecycle/versioning: {@link #policyKey()} identifies "the same policy" across edits;
 * {@link #version()} and {@link #status()} track its history. Only {@link #ACTIVE} policies are
 * ever consulted by {@link PolicyPort#policiesFor} for a live authorization decision — a
 * {@link #DRAFT} exists only to be validated/simulated/published, never enforced directly.
 */
public record Policy(
        String id,
        String policyKey,
        int version,
        String status,
        Permission permission,
        String role,
        List<String> conditionExpressions) {

    public static final String DRAFT = "DRAFT";
    public static final String ACTIVE = "ACTIVE";
    public static final String DEPRECATED = "DEPRECATED";
    public static final String DISABLED = "DISABLED";
    private static final Set<String> VALID_STATUSES = Set.of(DRAFT, ACTIVE, DEPRECATED, DISABLED);

    public Policy {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("id must not be blank");
        }
        if (permission == null) {
            throw new IllegalArgumentException("permission must not be null");
        }
        conditionExpressions = conditionExpressions == null ? List.of() : List.copyOf(conditionExpressions);
        if (policyKey == null || policyKey.isBlank()) {
            policyKey = id;
        }
        if (version <= 0) {
            version = 1;
        }
        if (status == null) {
            status = ACTIVE;
        }
        if (!VALID_STATUSES.contains(status)) {
            throw new IllegalArgumentException("status must be one of " + VALID_STATUSES + ", got: " + status);
        }
    }

    /** Convenience constructor for the common case: a single, already-active, unversioned policy. */
    public Policy(String id, Permission permission, String role, List<String> conditionExpressions) {
        this(id, id, 1, ACTIVE, permission, role, conditionExpressions);
    }

    public boolean isActive() {
        return ACTIVE.equals(status);
    }

    public boolean isDraft() {
        return DRAFT.equals(status);
    }
}
