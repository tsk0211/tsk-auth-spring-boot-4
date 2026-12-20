package dev.tsk.auth.core.authz.engine;

/**
 * What one {@link AuthorizationRule} decided after inspecting an {@link AuthorizationContext}.
 * {@code CONTINUE} lets later rules keep contributing grants; {@code DENY} is terminal
 * (fail-closed) and short-circuits the rest of the pipeline.
 */
public record RuleVerdict(Outcome outcome, String reasonCode) {

    public enum Outcome { CONTINUE, DENY }

    public static RuleVerdict cont() {
        return new RuleVerdict(Outcome.CONTINUE, null);
    }

    public static RuleVerdict deny(String reasonCode) {
        return new RuleVerdict(Outcome.DENY, reasonCode);
    }
}
