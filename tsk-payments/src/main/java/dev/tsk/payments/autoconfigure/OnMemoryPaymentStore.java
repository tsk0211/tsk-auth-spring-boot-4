package dev.tsk.payments.autoconfigure;

import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;

import java.util.Locale;

/** Matches only when {@code tsk.payments.store=memory}: payments are never kept in memory by accident. */
class OnMemoryPaymentStore extends SpringBootCondition {

    static final String PROPERTY = "tsk.payments.store";

    @Override
    public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
        String value = context.getEnvironment().getProperty(PROPERTY, "auto").trim().toLowerCase(Locale.ROOT);
        return "memory".equals(value) ? ConditionOutcome.match(PROPERTY + "=memory") : ConditionOutcome.noMatch(PROPERTY + "=" + value);
    }
}
