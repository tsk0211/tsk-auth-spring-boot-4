package dev.tsk.auth.core.authz.engine;

/**
 * One step of the fail-closed authorization pipeline. Grant rules add permissions to
 * {@link EvaluationState} and return {@link RuleVerdict#cont()}; veto rules inspect the state
 * accumulated so far and return {@link RuleVerdict#deny(String)} to terminate the pipeline.
 *
 * A rule that throws is treated by {@link PolicyEngine} as an implicit deny — rules should not
 * rely on their own exceptions to signal denial, but the engine fails closed regardless.
 */
public interface AuthorizationRule {

    RuleVerdict evaluate(AuthorizationContext ctx, EvaluationState state);
}
