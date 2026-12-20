package dev.tsk.auth.core.authz.rebac;

import java.time.Instant;

/**
 * A single Policy Assignment: a grant (or explicit denial) of a {@link dev.tsk.auth.core.authz.rbac.Role}
 * to a subject, scoped to one resource: {@code subject -> role -> resource}. This is the ReBAC
 * primitive — it answers both "what can this subject do" (via the role's permissions) and "where"
 * (via the resource) in one row, since the two are inseparable: a role only ever means something
 * in the context of the resource it was granted on.
 *
 * {@link #effect()} is {@link #EFFECT_ALLOW} (the common case) or {@link #EFFECT_DENY} — an
 * applicable DENY assignment always overrides an applicable ALLOW for the same permission,
 * regardless of evaluation order (see {@code RbacRoleGrantRule}/{@code TskPolicyEngine}).
 * {@link #status()} is {@link #STATUS_ACTIVE} or {@link #STATUS_REVOKED} — revocation is a soft
 * state transition (not a delete), so assignment history stays auditable; every read path must
 * only honor {@link #STATUS_ACTIVE} rows.
 */
public record Relationship(
        String id,
        PrincipalRef subject,
        ResourceRef resource,
        String role,
        Instant grantedAt,
        String grantedBy,
        String effect,
        String status) {

    public static final String EFFECT_ALLOW = "ALLOW";
    public static final String EFFECT_DENY = "DENY";
    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_REVOKED = "REVOKED";

    public Relationship {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("id must not be blank");
        }
        if (subject == null) {
            throw new IllegalArgumentException("subject must not be null");
        }
        if (resource == null) {
            throw new IllegalArgumentException("resource must not be null");
        }
        if (role == null || role.isBlank()) {
            throw new IllegalArgumentException("role must not be blank");
        }
        if (effect == null) {
            effect = EFFECT_ALLOW;
        }
        if (!EFFECT_ALLOW.equals(effect) && !EFFECT_DENY.equals(effect)) {
            throw new IllegalArgumentException("effect must be ALLOW or DENY, got: " + effect);
        }
        if (status == null) {
            status = STATUS_ACTIVE;
        }
        if (!STATUS_ACTIVE.equals(status) && !STATUS_REVOKED.equals(status)) {
            throw new IllegalArgumentException("status must be ACTIVE or REVOKED, got: " + status);
        }
    }

    /** Convenience constructor for the common case: an active ALLOW assignment. */
    public Relationship(String id, PrincipalRef subject, ResourceRef resource, String role,
                         Instant grantedAt, String grantedBy) {
        this(id, subject, resource, role, grantedAt, grantedBy, EFFECT_ALLOW, STATUS_ACTIVE);
    }

    public boolean isDeny() {
        return EFFECT_DENY.equals(effect);
    }

    public boolean isActive() {
        return STATUS_ACTIVE.equals(status);
    }
}
