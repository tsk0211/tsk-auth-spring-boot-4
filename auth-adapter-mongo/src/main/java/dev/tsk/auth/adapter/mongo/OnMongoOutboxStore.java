package dev.tsk.auth.adapter.mongo;

import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;

import java.util.Locale;

/**
 * Matches when {@code tsk.email.outbox.store} is unset, blank, {@code auto} or {@code mongo}: with this adapter on the
 * classpath, mail waits in MongoDB unless another store is named, so a restart does not lose it.
 */
class OnMongoOutboxStore extends SpringBootCondition {

    private static final String PROPERTY = "tsk.email.outbox.store";

    @Override
    public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
        String value = context.getEnvironment().getProperty(PROPERTY, "auto").trim().toLowerCase(Locale.ROOT);
        boolean match = value.isEmpty() || value.equals("auto") || value.equals("mongo");
        return match ? ConditionOutcome.match(PROPERTY + "=" + value) : ConditionOutcome.noMatch(PROPERTY + "=" + value);
    }
}
