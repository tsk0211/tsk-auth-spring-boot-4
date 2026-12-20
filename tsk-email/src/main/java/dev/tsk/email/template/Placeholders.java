package dev.tsk.email.template;

import java.util.regex.Pattern;

/** The placeholder grammar shared by the engine and the validator. */
final class Placeholders {

    private static final String PATH = "[A-Za-z0-9_][A-Za-z0-9_.-]*";

    /** {@code {{user.name}}} */
    static final Pattern VAR = Pattern.compile("\\{\\{\\s*(" + PATH + ")\\s*}}");
    /** {@code {{#if user.city}} ... {{/if}}} (one level; no nesting) */
    static final Pattern BLOCK = Pattern.compile("\\{\\{#if\\s+(" + PATH + ")\\s*}}(.*?)\\{\\{/if}}", Pattern.DOTALL);
    static final Pattern IF_OPEN = Pattern.compile("\\{\\{#if\\s+(" + PATH + ")\\s*}}");
    static final Pattern IF_CLOSE = Pattern.compile("\\{\\{/if}}");

    private Placeholders() {}
}
