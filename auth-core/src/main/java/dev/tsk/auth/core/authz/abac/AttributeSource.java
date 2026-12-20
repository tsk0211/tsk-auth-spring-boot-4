package dev.tsk.auth.core.authz.abac;

import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.ResourceRef;

/**
 * Resolves the {@link Attributes} used to evaluate ABAC {@link Condition}s. Implementations must
 * source values server-side only (e.g. from the loaded principal/resource entity) — never from
 * unvalidated request input, since these values directly gate access decisions.
 */
public interface AttributeSource {

    /** Attributes describing the acting principal (e.g. tenantId, active, plan). */
    Attributes actorAttributes(PrincipalRef principal);

    /** Attributes describing the target resource (e.g. tenantId, status, ownerId). */
    Attributes resourceAttributes(ResourceRef resource);
}
