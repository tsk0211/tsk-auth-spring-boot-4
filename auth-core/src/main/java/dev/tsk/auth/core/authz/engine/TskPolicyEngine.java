package dev.tsk.auth.core.authz.engine;

import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Runs the ordered {@link AuthorizationRule} pipeline. Fail-closed by construction:
 * <ul>
 *   <li>Any rule (or any port it calls) throwing is caught and treated as
 *       {@link AuthorizationDecision#PORT_ERROR} deny — an authorization decision must never
 *       propagate an exception as an ambiguous 500 that might be mistaken for "allowed".</li>
 *   <li>A rule returning {@link RuleVerdict.Outcome#DENY} short-circuits — but even then, if an
 *       applicable explicit DENY relationship was already recorded for this permission
 *       ({@link EvaluationState#isDenied}), the reported reason is {@link AuthorizationDecision#EXPLICIT_DENY},
 *       not whatever the short-circuiting rule's own reason was (e.g. {@code ATTRIBUTE_CONDITION_FAILED}).
 *       The outcome is deny either way, but the *reason* an admin/debug tool sees must reflect the
 *       most authoritative cause, not an incidental one a different, unrelated grant path tripped
 *       over first.</li>
 *   <li>Otherwise, precedence is applied in a fixed order that does not depend on relationship
 *       insertion/query order or which rule happened to record what first:
 *       applicable explicit DENY ({@link EvaluationState#isDenied}) beats applicable ALLOW
 *       ({@link EvaluationState#grants}) beats the default deny. This check runs after every rule
 *       has finished (not inline in {@link dev.tsk.auth.core.authz.engine.rule.RbacRoleGrantRule}),
 *       so a DENY relationship always wins even if it happened to be recorded after an ALLOW.</li>
 *   <li>If nothing denied and the requested permission was never granted, reaching the end of the
 *       pipeline is itself a deny ({@link AuthorizationDecision#NO_RULE_MATCHED}), not an implicit
 *       allow.</li>
 * </ul>
 */
public class TskPolicyEngine implements PolicyEngine {

    private static final Logger log = Logger.getLogger(TskPolicyEngine.class.getName());

    private final List<AuthorizationRule> rules;

    public TskPolicyEngine(List<AuthorizationRule> rules) {
        this.rules = List.copyOf(rules);
    }

    @Override
    public AuthorizationDecision authorize(AuthorizationContext ctx) {
        try {
            EvaluationState state = new EvaluationState();
            for (AuthorizationRule rule : rules) {
                RuleVerdict verdict = rule.evaluate(ctx, state);
                if (verdict.outcome() == RuleVerdict.Outcome.DENY) {
                    if (state.isDenied(ctx.permission())) {
                        return AuthorizationDecision.deny(AuthorizationDecision.EXPLICIT_DENY);
                    }
                    return AuthorizationDecision.deny(verdict.reasonCode());
                }
            }
            if (state.isDenied(ctx.permission())) {
                return AuthorizationDecision.deny(AuthorizationDecision.EXPLICIT_DENY);
            }
            if (!state.grants(ctx.permission())) {
                String reason = state.matchedRelationships().isEmpty()
                        ? AuthorizationDecision.NO_RELATIONSHIP
                        : AuthorizationDecision.NO_ROLE_PERMISSION;
                return AuthorizationDecision.deny(reason);
            }
            return AuthorizationDecision.allow();
        } catch (RuntimeException e) {
            // Still a deny, but never a silent one: a DB outage or a malformed stored ABAC expression
            // would otherwise be indistinguishable from "this user has no access" for everyone.
            log.log(Level.WARNING, "[tsk-auth] Authorization failed closed for permission "
                    + ctx.permission() + " on " + ctx.resource() + ": " + e, e);
            return AuthorizationDecision.deny(AuthorizationDecision.PORT_ERROR);
        }
    }
}
