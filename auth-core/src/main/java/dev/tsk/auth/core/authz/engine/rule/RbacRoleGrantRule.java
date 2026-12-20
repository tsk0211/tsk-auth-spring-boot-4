package dev.tsk.auth.core.authz.engine.rule;

import dev.tsk.auth.core.authz.engine.AuthorizationContext;
import dev.tsk.auth.core.authz.engine.AuthorizationRule;
import dev.tsk.auth.core.authz.engine.EvaluationState;
import dev.tsk.auth.core.authz.engine.RuleVerdict;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.authz.rebac.ScopeHierarchyPort;
import dev.tsk.auth.core.authz.resource.ResourceDescriptor;
import dev.tsk.auth.core.authz.resource.ResourceRegistry;

import java.util.Optional;

/**
 * Combined RBAC+ReBAC grant rule: a {@link Relationship} row IS {@code subject -> role ->
 * resource}, so "what can this actor do" and "on which resource" are answered together by one
 * lookup, not two independent gates. Walks the resource up through {@link ScopeHierarchyPort} (a
 * relationship granted on a parent resource implies access to its children) up to
 * {@link #MAX_HIERARCHY_DEPTH}, bounding the walk against a cyclic/misconfigured hierarchy port.
 *
 * For every ACTIVE relationship found (direct, or on an ancestor resource, or on the reserved
 * {@link ResourceRef#global()} scope), the role's permissions are recorded into
 * {@link EvaluationState} as either a grant ({@link Relationship#EFFECT_ALLOW}) or an explicit
 * denial ({@link Relationship#EFFECT_DENY}) — see {@link EvaluationState#grant} /
 * {@link EvaluationState#deny}. Revoked relationships ({@link Relationship#STATUS_REVOKED}) are
 * skipped defensively even though the store layer should already exclude them, so an
 * {@link RelationshipPort} implementation that forgets to filter by status still fails closed
 * rather than reviving a revoked grant. This rule only ever continues (never denies outright) —
 * the engine's final check, and any applicable DENY recorded here, decide the outcome.
 *
 * The hierarchy walk to ancestor resources only happens if the requested action is inheritable
 * for the requested resource's type, per {@link ResourceDescriptor#isActionInheritable}: a grant
 * on a parent PROJECT should not silently cover its child SECRET's actions if the SECRET type
 * declares them non-inheritable. When {@code resourceRegistry} is {@code null} or the resource
 * type/descriptor is unknown to it, this restriction does not apply (every action inherits) —
 * preserving the engine's original behavior for consuming apps that don't opt into the Registry.
 */
public class RbacRoleGrantRule implements AuthorizationRule {

    public static final int MAX_HIERARCHY_DEPTH = 16;

    private final RelationshipPort relationshipPort;
    private final ScopeHierarchyPort scopeHierarchyPort;
    private final RolePermissionPort rolePermissionPort;
    private final ResourceRegistry resourceRegistry;

    public RbacRoleGrantRule(RelationshipPort relationshipPort,
                              ScopeHierarchyPort scopeHierarchyPort,
                              RolePermissionPort rolePermissionPort) {
        this(relationshipPort, scopeHierarchyPort, rolePermissionPort, null);
    }

    public RbacRoleGrantRule(RelationshipPort relationshipPort,
                              ScopeHierarchyPort scopeHierarchyPort,
                              RolePermissionPort rolePermissionPort,
                              ResourceRegistry resourceRegistry) {
        this.relationshipPort = relationshipPort;
        this.scopeHierarchyPort = scopeHierarchyPort;
        this.rolePermissionPort = rolePermissionPort;
        this.resourceRegistry = resourceRegistry;
    }

    @Override
    public RuleVerdict evaluate(AuthorizationContext ctx, EvaluationState state) {
        // Global-scope relationships always apply, regardless of the requested resource.
        grantFrom(relationshipPort.findBySubjectAndResource(ctx.principal(), ResourceRef.global()), state);

        ResourceRef requested = ctx.resource();
        if (requested == null || requested.isGlobal()) {
            return RuleVerdict.cont();
        }

        grantFrom(relationshipPort.findBySubjectAndResource(ctx.principal(), requested), state);

        if (!isInheritable(requested, ctx.permission())) {
            return RuleVerdict.cont();
        }

        ResourceRef current = requested;
        int depth = 0;
        while (depth < MAX_HIERARCHY_DEPTH) {
            Optional<ResourceRef> parent = scopeHierarchyPort.parentOf(current);
            if (parent.isEmpty()) {
                break;
            }
            current = parent.get();
            if (!current.isGlobal()) {
                grantFrom(relationshipPort.findBySubjectAndResource(ctx.principal(), current), state);
            }
            depth++;
        }

        return RuleVerdict.cont();
    }

    private boolean isInheritable(ResourceRef resource, Permission permission) {
        if (resourceRegistry == null) {
            return true;
        }
        Optional<ResourceDescriptor> descriptor = resourceRegistry.byType(resource.resourceType());
        return descriptor.isEmpty() || descriptor.get().isActionInheritable(permission.action());
    }

    private void grantFrom(java.util.Set<Relationship> relationships, EvaluationState state) {
        for (Relationship relationship : relationships) {
            if (!relationship.isActive()) {
                continue;
            }
            state.addMatchedRelationship(relationship);
            for (Permission permission : rolePermissionPort.permissionsForRole(relationship.role())) {
                if (relationship.isDeny()) {
                    state.deny(permission, relationship);
                } else {
                    state.grant(permission, relationship);
                }
            }
        }
    }
}
