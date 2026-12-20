package dev.tsk.auth.core.authz.engine.rule;

import dev.tsk.auth.core.authz.Policy;
import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.abac.AttributeSource;
import dev.tsk.auth.core.authz.abac.Attributes;
import dev.tsk.auth.core.authz.abac.Condition;
import dev.tsk.auth.core.authz.abac.ConditionRegistry;
import dev.tsk.auth.core.authz.engine.AuthorizationContext;
import dev.tsk.auth.core.authz.engine.AuthorizationDecision;
import dev.tsk.auth.core.authz.engine.AuthorizationRule;
import dev.tsk.auth.core.authz.engine.EvaluationState;
import dev.tsk.auth.core.authz.engine.RuleVerdict;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rebac.Relationship;

import java.util.Set;

/**
 * ABAC gate, run after the RBAC+ReBAC grant rules: even if a relationship grants a role whose
 * permissions cover the requested permission, any {@link Policy} conditions attached to that
 * (permission, role) pair — or role-agnostic conditions on the permission — must all hold given
 * the actor/resource {@link Attributes}. A requested permission with zero attached policies passes
 * through unrestricted.
 *
 * A user can hold more than one relationship that independently grants the requested permission
 * (e.g. an unconditional ADMIN grant and a conditional CONTRACTOR grant on the same resource).
 * Each such relationship is a separate grant path with its own conditions ({@link Policy#role()}
 * scopes a policy "only to grants made via that specific role" per its javadoc) — a failing
 * condition on one path must not veto a permission an unrelated path already grants
 * unconditionally. So this rule only denies if EVERY granting relationship's path fails; it only
 * evaluates conditions attached to relationships that actually granted the requested permission
 * ({@link EvaluationState#grantorsFor}), not every relationship matched during the hierarchy walk.
 */
public class AbacConditionRule implements AuthorizationRule {

    private final PolicyPort policyPort;
    private final AttributeSource attributeSource;
    private final ConditionRegistry conditionRegistry;

    public AbacConditionRule(PolicyPort policyPort, AttributeSource attributeSource,
                              ConditionRegistry conditionRegistry) {
        this.policyPort = policyPort;
        this.attributeSource = attributeSource;
        this.conditionRegistry = conditionRegistry;
    }

    @Override
    public RuleVerdict evaluate(AuthorizationContext ctx, EvaluationState state) {
        if (!state.grants(ctx.permission())) {
            // Nothing granted this permission yet — no conditions to check; the engine's final
            // permission-match check will deny on its own.
            return RuleVerdict.cont();
        }

        Attributes actorAttrs = attributeSource.actorAttributes(ctx.principal());
        Attributes resourceAttrs = attributeSource.resourceAttributes(ctx.resource());

        Set<Relationship> grantors = state.grantorsFor(ctx.permission());
        if (grantors.isEmpty()) {
            // Should not happen given state.grants(ctx.permission()) is true above, but fail
            // closed rather than silently allowing an unattributed grant through unconditioned.
            return RuleVerdict.deny(AuthorizationDecision.ATTRIBUTE_CONDITION_FAILED);
        }

        for (Relationship relationship : grantors) {
            if (pathSatisfiesConditions(ctx.permission(), relationship, actorAttrs, resourceAttrs)) {
                return RuleVerdict.cont();
            }
        }

        return RuleVerdict.deny(AuthorizationDecision.ATTRIBUTE_CONDITION_FAILED);
    }

    /** Whether every condition attached to {@code permission} via {@code relationship}'s role (plus role-agnostic ones) holds. */
    private boolean pathSatisfiesConditions(Permission permission, Relationship relationship,
                                             Attributes actorAttrs, Attributes resourceAttrs) {
        for (Policy policy : policyPort.policiesFor(permission, relationship.role())) {
            for (String expression : policy.conditionExpressions()) {
                Condition condition = conditionRegistry.parse(expression);
                if (!condition.test(actorAttrs, resourceAttrs)) {
                    return false;
                }
            }
        }
        return true;
    }
}
