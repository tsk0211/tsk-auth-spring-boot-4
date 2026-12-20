package dev.tsk.email.autoconfigure;

import dev.tsk.email.outbox.EmailOutboxStore;
import dev.tsk.email.outbox.InMemoryEmailOutboxStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.mail.autoconfigure.MailSenderAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import static org.assertj.core.api.Assertions.assertThat;

/** An in-memory outbox loses waiting mail on restart, so startup says so. */
@ExtendWith(OutputCaptureExtension.class)
class OutboxDurabilityWarningTest {

    private static final String WARNING = "The email outbox is in memory";

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(MailSenderAutoConfiguration.class, TskEmailAutoConfiguration.class))
            .withPropertyValues("tsk.email.provider=smtp", "tsk.email.from-address=noreply@app.test", "spring.mail.host=localhost");

    @Test
    void defaultIsAutoAndFallsBackToMemoryWithAWarning(CapturedOutput out) {
        assertThat(new TskEmailProperties().getOutbox().getStore()).isEqualTo("auto");
        runner.run(ctx -> assertThat(ctx.getBean(EmailOutboxStore.class)).isInstanceOf(InMemoryEmailOutboxStore.class));
        assertThat(out).contains(WARNING);
    }

    @Test
    void choosingMemoryStillWarns(CapturedOutput out) {
        runner.withPropertyValues("tsk.email.outbox.store=memory").run(ctx -> assertThat(ctx).hasNotFailed());
        assertThat(out).contains(WARNING);
    }

    @Test
    void anApplicationStoreGivesNoWarning(CapturedOutput out) {
        runner.withPropertyValues("tsk.email.outbox.store=custom")
                .withBean(EmailOutboxStore.class, () -> new InMemoryEmailOutboxStore(3) { })
                .run(ctx -> assertThat(ctx).hasNotFailed());
        assertThat(out).doesNotContain(WARNING);
    }

    @Test
    void blankOrMissingStoreMeansAuto() {
        TskEmailProperties.Outbox o = new TskEmailProperties().getOutbox();
        o.setStore(" ");
        assertThat(o.getStore()).isEqualTo("auto");
        o.setStore(null);
        assertThat(o.getStore()).isEqualTo("auto");
        o.setStore(" Mongo ");
        assertThat(o.getStore()).isEqualTo("mongo");
    }
}
