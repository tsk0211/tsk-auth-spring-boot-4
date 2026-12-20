package dev.tsk.auth.core.authz.rebac;

import java.util.Set;

/**
 * Port for persisting and querying {@link Relationship} rows: the direct
 * {@code subject -> role -> resource} assignments. Deliberately answers only *direct* assignment
 * queries — no inheritance/hierarchy logic lives here, that's {@link ScopeHierarchyPort}'s job,
 * composed by the engine.
 */
public interface RelationshipPort {

    /** All relationships directly held by a subject. */
    Set<Relationship> findBySubject(PrincipalRef subject);

    /** All relationships a subject directly holds on one specific resource. */
    Set<Relationship> findBySubjectAndResource(PrincipalRef subject, ResourceRef resource);

    /** Every subject holding {@code role} on {@code resource} — e.g. "who is GLOBAL/OWNER". */
    Set<Relationship> findByResourceAndRole(ResourceRef resource, String role);

    /** Grants (ALLOW) {@code role} to {@code subject} on {@code resource}. */
    Relationship grant(PrincipalRef subject, ResourceRef resource, String role, String grantedBy);

    /**
     * Creates a Policy Assignment for {@code subject} on {@code resource} with the given
     * {@link Relationship#effect()} ({@link Relationship#EFFECT_ALLOW} or
     * {@link Relationship#EFFECT_DENY}) — an applicable DENY assignment always overrides an
     * applicable ALLOW for the same permission. Default implementation only supports ALLOW (for
     * {@link RelationshipPort} implementations, typically test doubles, that predate DENY
     * assignments); real adapters must override this.
     */
    default Relationship grant(PrincipalRef subject, ResourceRef resource, String role, String grantedBy, String effect) {
        if (Relationship.EFFECT_DENY.equals(effect)) {
            throw new UnsupportedOperationException(
                    getClass().getSimpleName() + " does not support DENY assignments");
        }
        return grant(subject, resource, role, grantedBy);
    }

    /** Revokes a relationship by id (soft: marks it {@link Relationship#STATUS_REVOKED}). No-op if it doesn't exist. */
    void revoke(String relationshipId);
}
