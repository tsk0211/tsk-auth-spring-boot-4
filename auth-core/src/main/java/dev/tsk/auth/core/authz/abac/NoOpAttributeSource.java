package dev.tsk.auth.core.authz.abac;

import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.ResourceRef;

/**
 * Default {@link AttributeSource}: no attributes known about anyone. ABAC conditions referencing
 * an actor/resource field simply won't match anything until a consuming app overrides this with
 * a {@code @Bean} that reads real attributes (tenant id, subscription plan, resource status, ...).
 */
public class NoOpAttributeSource implements AttributeSource {

    @Override
    public Attributes actorAttributes(PrincipalRef principal) {
        return Attributes.empty();
    }

    @Override
    public Attributes resourceAttributes(ResourceRef resource) {
        return Attributes.empty();
    }
}
