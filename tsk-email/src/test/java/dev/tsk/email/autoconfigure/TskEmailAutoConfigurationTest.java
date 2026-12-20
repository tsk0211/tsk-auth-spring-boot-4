package dev.tsk.email.autoconfigure;

import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.sender.EmailSender;
import dev.tsk.email.sender.NoopEmailSender;
import dev.tsk.email.outbox.EmailOutbox;
import dev.tsk.email.outbox.EmailOutboxStore;
import dev.tsk.email.outbox.InMemoryEmailOutboxStore;
import dev.tsk.email.outbox.OutboxEmailSender;
import dev.tsk.email.sender.SmtpEmailSender;
import dev.tsk.email.template.EmailRenderer;
import dev.tsk.email.template.TemplateSchema;
import dev.tsk.email.template.TemplateSchemaProvider;
import dev.tsk.email.template.TemplateSchemaRegistry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.mail.autoconfigure.MailSenderAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class TskEmailAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(MailSenderAutoConfiguration.class, TskEmailAutoConfiguration.class));

    @Test
    void defaultsToTheNoopSender() {
        runner.run(ctx -> {
            assertThat(ctx.getBean(EmailSender.class)).isInstanceOf(NoopEmailSender.class);
            assertThat(ctx).hasSingleBean(EmailRenderer.class);
            // must not throw: dropped, not failed
            ctx.getBean(EmailSender.class).send(EmailMessage.of("a@b.com", "s", null, "t"));
        });
    }

    @Test
    void smtpGoesThroughTheInMemoryOutboxByDefault() {
        runner.withPropertyValues("tsk.email.provider=smtp", "tsk.email.from-address=noreply@app.test", "spring.mail.host=localhost")
                .run(ctx -> {
                    assertThat(ctx.getBean(EmailSender.class)).isInstanceOf(OutboxEmailSender.class);
                    assertThat(ctx.getBean(EmailSender.class).name()).isEqualTo("smtp");
                    assertThat(ctx).hasSingleBean(EmailOutbox.class);
                    assertThat(ctx.getBean(EmailOutboxStore.class)).isInstanceOf(InMemoryEmailOutboxStore.class);
                });
    }

    @Test
    void aDurableStoreThatIsNotOnTheClasspathFailsWithAMessageSayingWhatToAdd() {
        runner.withPropertyValues("tsk.email.provider=smtp", "tsk.email.from-address=noreply@app.test", "spring.mail.host=localhost",
                        "tsk.email.outbox.store=jpa")
                .run(ctx -> {
                    assertThat(ctx).hasFailed();
                    assertThat(ctx.getStartupFailure()).hasStackTraceContaining("add auth-adapter-jpa");
                });
    }

    @Test
    void anApplicationStoreIsUsed() {
        runner.withPropertyValues("tsk.email.provider=smtp", "tsk.email.from-address=noreply@app.test", "spring.mail.host=localhost",
                        "tsk.email.outbox.store=custom")
                .withBean(EmailOutboxStore.class, () -> new InMemoryEmailOutboxStore(3))
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(EmailOutbox.class).enqueue(EmailMessage.of("a@b.com", "s", null, "t"))).isNotNull();
                });
    }

    @Test
    void noOutboxWithoutAsync() {
        runner.withPropertyValues("tsk.email.provider=smtp", "tsk.email.async=false", "tsk.email.from-address=noreply@app.test", "spring.mail.host=localhost")
                .run(ctx -> assertThat(ctx).doesNotHaveBean(EmailOutbox.class));
    }

    @Test
    void theOutboxStartsWithEncryptionAndOwnerAlertsWhenTheyAreSet() {
        runner.withPropertyValues("tsk.email.provider=smtp", "tsk.email.from-address=noreply@app.test", "spring.mail.host=localhost",
                        "tsk.email.outbox.encryption.key=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                        "tsk.email.outbox.expiry.INVITATION=7d", "tsk.email.alerts.to=owner@app.test")
                .run(ctx -> assertThat(ctx).hasNotFailed().hasSingleBean(EmailOutbox.class));
    }

    @Test
    void aBadEncryptionKeyOrAlertAddressStopsStartupWithTheSettingsName() {
        runner.withPropertyValues("tsk.email.provider=smtp", "tsk.email.from-address=noreply@app.test", "spring.mail.host=localhost",
                        "tsk.email.outbox.encryption.key=too-short")
                .run(ctx -> assertThat(ctx.getStartupFailure()).hasStackTraceContaining("tsk.email.outbox.encryption.key"));
        runner.withPropertyValues("tsk.email.provider=smtp", "tsk.email.from-address=noreply@app.test", "spring.mail.host=localhost",
                        "tsk.email.alerts.to=not-an-address")
                .run(ctx -> assertThat(ctx.getStartupFailure()).hasStackTraceContaining("tsk.email.alerts.to"));
    }

    @Test
    void smtpCanBeUnqueued() {
        runner.withPropertyValues("tsk.email.provider=smtp", "tsk.email.async=false", "tsk.email.from-address=noreply@app.test", "spring.mail.host=localhost")
                .run(ctx -> assertThat(ctx.getBean(EmailSender.class)).isInstanceOf(SmtpEmailSender.class));
    }

    @Test
    void smtpWithoutMailSettingsFailsWithAMessageSayingWhatToSet() {
        runner.withPropertyValues("tsk.email.provider=smtp", "tsk.email.from-address=noreply@app.test")
                .run(ctx -> {
                    assertThat(ctx).hasFailed();
                    assertThat(ctx.getStartupFailure()).hasStackTraceContaining("spring.mail.host");
                });
    }

    @Test
    void smtpWithoutFromAddressFails() {
        runner.withPropertyValues("tsk.email.provider=smtp", "spring.mail.host=localhost")
                .run(ctx -> {
                    assertThat(ctx).hasFailed();
                    assertThat(ctx.getStartupFailure()).hasStackTraceContaining("tsk.email.from-address");
                });
    }

    @Configuration(proxyBeanMethods = false)
    static class CustomSender {
        @Bean
        EmailSender mine() {
            return new EmailSender() {
                public void send(EmailMessage m) { }
                public String name() { return "mine"; }
            };
        }
    }

    @Test
    void anApplicationSenderWins() {
        runner.withUserConfiguration(CustomSender.class)
                .withPropertyValues("tsk.email.provider=smtp", "tsk.email.from-address=noreply@app.test", "spring.mail.host=localhost")
                .run(ctx -> assertThat(ctx.getBean(EmailSender.class).name()).isEqualTo("mine"));
    }

    @Test
    void externalFolderOverridesBuiltInTemplates(@TempDir Path dir) throws Exception {
        Files.writeString(dir.resolve("GREETING.subject.txt"), "Overridden {{user.name}}");
        Files.writeString(dir.resolve("GREETING.txt"), "Body");
        runner.withPropertyValues("tsk.email.templates.location=" + dir.toString().replace('\\', '/'))
                .run(ctx -> assertThat(ctx.getBean(EmailRenderer.class)
                        .render("GREETING", Map.of("user", Map.of("name", "Al"))).subject()).isEqualTo("Overridden Al"));
    }

    @Test
    void builtInTemplatesAreUsedWithoutAFolder() {
        runner.run(ctx -> assertThat(ctx.getBean(EmailRenderer.class)
                .render("GREETING", Map.of("user", Map.of("name", "Al"), "link", "https://a.test/x")).subject()).isEqualTo("Welcome Al"));
    }

    @Configuration(proxyBeanMethods = false)
    static class Schemas {
        @Bean
        TemplateSchemaProvider schemas() {
            return () -> List.of(TemplateSchema.builder("GREETING", "greeting").text("user.name", "name").build());
        }
    }

    @Test
    void schemaProvidersAreCollected() {
        runner.withUserConfiguration(Schemas.class).run(ctx ->
                assertThat(ctx.getBean(TemplateSchemaRegistry.class).find("GREETING")).isPresent());
    }

    // ── provider=chain ────────────────────────────────────────────────────────

    private static final String[] CHAIN = {
            "tsk.email.provider=chain",
            "tsk.email.chain=smtp:450,ses",
            "tsk.email.accounts.smtp.host=smtp.gmail.com",
            "tsk.email.accounts.smtp.username=me@gmail.com",
            "tsk.email.accounts.smtp.password=pw",
            "tsk.email.accounts.smtp.from-address=me@gmail.com",
            "tsk.email.accounts.ses.host=email-smtp.us-east-1.amazonaws.com",
            "tsk.email.accounts.ses.username=u",
            "tsk.email.accounts.ses.password=p",
            "tsk.email.accounts.ses.from-address=no-reply@app.test"};

    @Test
    void aChainGoesThroughTheOutboxByDefaultAndNeedsNoSpringMailSettings() {
        runner.withPropertyValues(CHAIN).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(EmailSender.class)).isInstanceOf(OutboxEmailSender.class);
            assertThat(ctx.getBean(EmailSender.class).name()).isEqualTo("chain");
        });
    }

    @Test
    void aChainCanBeUnqueued() {
        var props = new java.util.ArrayList<>(java.util.List.of(CHAIN));
        props.add("tsk.email.async=false");
        runner.withPropertyValues(props.toArray(String[]::new))
                .run(ctx -> assertThat(ctx.getBean(EmailSender.class)).isInstanceOf(dev.tsk.email.sender.FailoverEmailSender.class));
    }

    @Test
    void aChainNamingAnUnconfiguredAccountFailsWithAMessageSayingWhatToSet() {
        runner.withPropertyValues("tsk.email.provider=chain", "tsk.email.chain=smtp:5,ses",
                        "tsk.email.accounts.smtp.host=h", "tsk.email.accounts.smtp.from-address=a@b.com")
                .run(ctx -> {
                    assertThat(ctx).hasFailed();
                    assertThat(ctx.getStartupFailure()).hasStackTraceContaining("tsk.email.accounts.ses");
                });
    }

    @Test
    void aBadLimitOrAnEmptyChainFails() {
        runner.withPropertyValues("tsk.email.provider=chain", "tsk.email.chain=smtp:0",
                        "tsk.email.accounts.smtp.host=h", "tsk.email.accounts.smtp.from-address=a@b.com")
                .run(ctx -> assertThat(ctx).hasFailed());
        runner.withPropertyValues("tsk.email.provider=chain", "tsk.email.chain=smtp:abc",
                        "tsk.email.accounts.smtp.host=h", "tsk.email.accounts.smtp.from-address=a@b.com")
                .run(ctx -> assertThat(ctx).hasFailed());
        runner.withPropertyValues("tsk.email.provider=chain").run(ctx -> assertThat(ctx).hasFailed());
    }
}
