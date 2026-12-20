package dev.tsk.email.autoconfigure;

import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;

import java.util.Locale;

/** Matches when {@code tsk.email.outbox.store} is unset, blank, {@code auto} or {@code memory}. */
class OnMemoryOutboxStore extends SpringBootCondition {

    static final String PROPERTY = "tsk.email.outbox.store";

    @Override
    public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
        String value = context.getEnvironment().getProperty(PROPERTY, "auto").trim().toLowerCase(Locale.ROOT);
        boolean match = value.isEmpty() || value.equals("auto") || value.equals("memory");
        return match ? ConditionOutcome.match(PROPERTY + "=" + value) : ConditionOutcome.noMatch(PROPERTY + "=" + value);
    }
}
