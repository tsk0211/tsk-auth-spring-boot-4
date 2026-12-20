package dev.tsk.auth.core.authz;

import dev.tsk.auth.core.authz.rbac.Permission;

import java.util.List;
import java.util.Optional;

/**
 * Port for looking up {@link Policy} rows (ABAC conditions attached to a permission/role) and
 * managing their DRAFT/ACTIVE/DEPRECATED/DISABLED lifecycle.
 *
 * Lifecycle methods are default-implemented to throw {@link UnsupportedOperationException} so
 * {@link PolicyPort} implementations that only ever serve read-time evaluation (most test doubles)
 * don't need to implement policy administration; only a real adapter needs the full contract.
 */
public interface PolicyPort {

    /**
     * All {@link Policy#isActive() ACTIVE} policies that apply to {@code permission} when granted
     * via {@code role} — includes both role-specific policies and role-agnostic ones (where
     * {@link Policy#role()} is null). DRAFT/DEPRECATED/DISABLED versions must never be returned
     * here — this is the live-evaluation path, consulted on every authorization decision.
     */
    List<Policy> policiesFor(Permission permission, String role);

    /** Creates a new {@link Policy#DRAFT} policy — the start of the validate/simulate/publish lifecycle. */
    default Policy createDraft(String policyKey, Permission permission, String role,
                                String conditionExpression, String createdBy) {
        throw unsupported();
    }

    /** A single policy row (any status) by its own id — used to re-validate/simulate/publish a specific version. */
    default Optional<Policy> findById(String id) {
        throw unsupported();
    }

    /** Every version of the policy identified by {@code policyKey}, oldest first — for audit/history display. */
    default List<Policy> versionsFor(String policyKey) {
        throw unsupported();
    }

    /**
     * Transitions {@code id} to {@link Policy#ACTIVE}, deprecating whichever version of the same
     * {@link Policy#policyKey()} was previously ACTIVE (only one ACTIVE version per policy key at
     * a time). Every transition this causes must be recorded to the version audit trail.
     */
    default Policy publish(String id, String activatedBy) {
        throw unsupported();
    }

    /** Transitions {@code id} to {@link Policy#DISABLED} — audited like {@link #publish}. */
    default Policy disable(String id, String disabledBy) {
        throw unsupported();
    }

    private UnsupportedOperationException unsupported() {
        return new UnsupportedOperationException(getClass().getSimpleName() + " does not support policy lifecycle management");
    }
}
