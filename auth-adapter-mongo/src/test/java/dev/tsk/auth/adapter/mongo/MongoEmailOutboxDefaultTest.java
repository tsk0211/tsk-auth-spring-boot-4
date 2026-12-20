package dev.tsk.auth.adapter.mongo;

import dev.tsk.auth.adapter.mongo.store.MongoEmailOutboxStore;
import dev.tsk.email.autoconfigure.TskEmailAutoConfiguration;
import dev.tsk.email.outbox.EmailOutboxStore;
import dev.tsk.email.outbox.InMemoryEmailOutboxStore;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.data.mongodb.core.MongoTemplate;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/** With this adapter present, mail waits in MongoDB unless another store is named, so a restart does not lose it. */
class MongoEmailOutboxDefaultTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withBean(MongoTemplate.class, () -> mock(MongoTemplate.class))
            .withBean(MongoAdapterProperties.class, () -> { var p = new MongoAdapterProperties(); p.setCreateIndexes(false); return p; })
            .withUserConfiguration(MongoEmailOutboxConfiguration.class)
            .withConfiguration(AutoConfigurations.of(TskEmailAutoConfiguration.class));

    @Test
    void mongoIsTheDefaultStore() {
        runner.run(ctx -> assertThat(ctx.getBean(EmailOutboxStore.class)).isInstanceOf(MongoEmailOutboxStore.class));
        runner.withPropertyValues("tsk.email.outbox.store=auto")
                .run(ctx -> assertThat(ctx.getBean(EmailOutboxStore.class)).isInstanceOf(MongoEmailOutboxStore.class));
        runner.withPropertyValues("tsk.email.outbox.store=MONGO")
                .run(ctx -> assertThat(ctx.getBean(EmailOutboxStore.class)).isInstanceOf(MongoEmailOutboxStore.class));
    }

    @Test
    void memoryCanStillBeChosen() {
        runner.withPropertyValues("tsk.email.outbox.store=memory")
                .run(ctx -> assertThat(ctx.getBean(EmailOutboxStore.class)).isInstanceOf(InMemoryEmailOutboxStore.class));
    }

    @Test
    void anotherNamedStoreTurnsMongoOff() {
        runner.withPropertyValues("tsk.email.outbox.store=redis")
                .run(ctx -> assertThat(ctx).doesNotHaveBean(EmailOutboxStore.class));
    }

    @Test
    void theAdapterIsConfiguredBeforeTskEmailSoItsStoreWins() {
        String[] before = MongoAdapterAutoConfiguration.class.getAnnotation(AutoConfiguration.class).beforeName();
        assertThat(Arrays.asList(before)).contains(TskEmailAutoConfiguration.class.getName());
    }
}
