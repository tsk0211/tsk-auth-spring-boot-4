package dev.tsk.auth.core.authz.engine;

import dev.tsk.auth.core.authz.Policy;
import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.abac.AttributeSource;
import dev.tsk.auth.core.authz.abac.ConditionRegistry;
import dev.tsk.auth.core.authz.engine.rule.AbacConditionRule;
import dev.tsk.auth.core.authz.engine.rule.RbacRoleGrantRule;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ScopeHierarchyPort;
import dev.tsk.auth.core.authz.resource.ResourceRegistry;

import java.util.ArrayList;
import java.util.List;

/**
 * Runs a candidate (typically {@link Policy#DRAFT}) policy through the exact same rule pipeline
 * ({@link RbacRoleGrantRule} + {@link AbacConditionRule}) a real request would use — "simulation
 * must use the same evaluator as real authorization," not a parallel/approximate one — without
 * requiring the draft to actually be {@link Policy#ACTIVE} (which the live {@link PolicyPort}
 * would otherwise refuse to return, since only ACTIVE policies are ever consulted for a real
 * decision). Achieves this by wrapping the real {@link PolicyPort} for the one simulated call,
 * substituting the candidate policy for whatever's really active — every other input
 * (relationships, roles, resource hierarchy, attributes) is the real, live data. Substitution is
 * by {@link Policy#policyKey()}, not additive: a still-ACTIVE older version of the same policy key
 * is excluded from the simulated result rather than co-enforced alongside the candidate — "what
 * happens if I publish version 2" must reflect version 2 replacing version 1, not both applying
 * at once (which would make a less restrictive new version simulate as more restrictive than
 * either version alone, and could never pass if the two versions' conditions conflict).
 */
public class PolicySimulator {

    private final RelationshipPort relationshipPort;
    private final ScopeHierarchyPort scopeHierarchyPort;
    private final RolePermissionPort rolePermissionPort;
    private final ResourceRegistry resourceRegistry;
    private final PolicyPort policyPort;
    private final AttributeSource attributeSource;
    private final ConditionRegistry conditionRegistry;

    public PolicySimulator(RelationshipPort relationshipPort,
                            ScopeHierarchyPort scopeHierarchyPort,
                            RolePermissionPort rolePermissionPort,
                            ResourceRegistry resourceRegistry,
                            PolicyPort policyPort,
                            AttributeSource attributeSource,
                            ConditionRegistry conditionRegistry) {
        this.relationshipPort = relationshipPort;
        this.scopeHierarchyPort = scopeHierarchyPort;
        this.rolePermissionPort = rolePermissionPort;
        this.resourceRegistry = resourceRegistry;
        this.policyPort = policyPort;
        this.attributeSource = attributeSource;
        this.conditionRegistry = conditionRegistry;
    }

    /**
     * Evaluates {@code ctx} as if {@code candidatePolicy} were ACTIVE in place of whichever
     * version of {@link Policy#policyKey()} is really active (if any), alongside every other real
     * currently-active policy that is NOT a version of the same policy key.
     */
    public AuthorizationDecision simulate(Policy candidatePolicy, AuthorizationContext ctx) {
        PolicyPort withCandidate = new PolicyPort() {
            @Override
            public List<Policy> policiesFor(Permission permission, String role) {
                List<Policy> base = new ArrayList<>(policyPort.policiesFor(permission, role));
                if (candidatePolicy != null) {
                    base.removeIf(p -> p.policyKey().equals(candidatePolicy.policyKey()));
                    if (candidatePolicy.permission().matches(permission)
                            && (candidatePolicy.role() == null || candidatePolicy.role().equals(role))) {
                        base.add(candidatePolicy);
                    }
                }
                return base;
            }
        };

        PolicyEngine engine = new TskPolicyEngine(List.of(
                new RbacRoleGrantRule(relationshipPort, scopeHierarchyPort, rolePermissionPort, resourceRegistry),
                new AbacConditionRule(withCandidate, attributeSource, conditionRegistry)
        ));
        return engine.authorize(ctx);
    }
}
