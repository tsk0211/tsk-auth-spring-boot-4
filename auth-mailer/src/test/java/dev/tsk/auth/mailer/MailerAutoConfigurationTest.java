package dev.tsk.auth.mailer;

import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEmailNotificationPort;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.EmailTemplateStore;
import dev.tsk.auth.core.port.EmailVerificationPort;
import dev.tsk.auth.core.port.EmailVerificationStore;
import dev.tsk.auth.core.port.NotificationPreferenceStore;
import dev.tsk.auth.core.port.PostRegistrationHook;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.mailer.alert.CompositeAuthEventPublisher;
import dev.tsk.auth.mailer.alert.EventMailDispatcher;
import dev.tsk.auth.mailer.template.EmailTemplateAdminService;
import dev.tsk.auth.mailer.template.StoreTemplateSource;
import dev.tsk.auth.mailer.unsubscribe.UnsubscribeService;
import dev.tsk.auth.mailer.verification.EmailVerificationTrigger;
import dev.tsk.email.autoconfigure.TskEmailAutoConfiguration;
import dev.tsk.email.sender.EmailSender;
import dev.tsk.email.template.TemplateSchemaRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.mail.autoconfigure.MailSenderAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class MailerAutoConfigurationTest {

    private static final String SECRET = java.util.Base64.getEncoder().encodeToString("master-secret-master-secret-1234".getBytes());

    /** The beans the host application and the adapters would normally provide. */
    @Configuration(proxyBeanMethods = false)
    static class Host {
        @Bean UserStore userStore() { return mock(UserStore.class); }
        @Bean AttemptTracker attemptTracker() { return mock(AttemptTracker.class); }
        @Bean EmailVerificationStore verificationStore() { return mock(EmailVerificationStore.class); }
        @Bean NotificationPreferenceStore preferenceStore() { return new Fixtures.MemoryPreferenceStore(); }
        @Bean EmailTemplateStore templateStore() { return new Fixtures.MemoryTemplateStore(); }
        @Bean dev.tsk.auth.core.port.CredentialStore credentialStore() { return mock(dev.tsk.auth.core.port.CredentialStore.class); }
        @Bean dev.tsk.auth.core.user.UserType userType() { return new dev.tsk.auth.core.user.UserType(dev.tsk.auth.core.model.BaseUser.class); }
        @Bean dev.tsk.auth.core.id.IdAssigner ids() { return new dev.tsk.auth.core.id.IdAssigner(spec -> "id-1"); }
        @Bean AuthEventPublisher eventPublisher() { return e -> { }; }
        @Bean PostRegistrationHook hook() { return u -> { }; }
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(MailSenderAutoConfiguration.class, TskEmailAutoConfiguration.class, MailerAutoConfiguration.class))
            .withUserConfiguration(Host.class);

    private ApplicationContextRunner smtp() {
        return runner.withPropertyValues("tsk.email.provider=smtp", "tsk.email.from-address=noreply@app.test", "spring.mail.host=localhost",
                "tsk.auth.jwt.master-secret=" + SECRET, "tsk.auth.email-verification.url-base=https://app.test",
                "tsk.auth.email.unsubscribe.page-url=https://app.test/unsubscribe");
    }

    @Test
    void withoutAProviderOnlyTheQuietPartsExist() {
        runner.run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(AuthMailService.class);
            assertThat(ctx.getBean(AuthNotificationPort.class)).isInstanceOf(AsyncAuthEmailNotificationPort.class);
            assertThat(ctx).doesNotHaveBean(EmailVerificationPort.class);
            assertThat(ctx).doesNotHaveBean(EventMailDispatcher.class);
            assertThat(ctx).doesNotHaveBean(UnsubscribeService.class);
            // events and the registration hook are left exactly as they were
            assertThat(ctx.getBean(AuthEventPublisher.class)).isNotInstanceOf(CompositeAuthEventPublisher.class);
            assertThat(ctx.getBean(PostRegistrationHook.class)).isNotInstanceOf(EmailVerificationTrigger.class);
        });
    }

    @Test
    void withASmtpProviderEverythingIsWired() {
        smtp().run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(EmailVerificationPort.class);
            assertThat(ctx).hasSingleBean(EventMailDispatcher.class);
            assertThat(ctx).hasSingleBean(UnsubscribeService.class);
            assertThat(ctx).hasSingleBean(EmailTemplateAdminService.class);
            assertThat(ctx).hasSingleBean(dev.tsk.auth.mailer.invitation.InvitationService.class);
            assertThat(ctx).hasSingleBean(StoreTemplateSource.class);
            // decorated, not replaced
            assertThat(ctx.getBean(AuthEventPublisher.class)).isInstanceOf(CompositeAuthEventPublisher.class);
            assertThat(ctx.getBean(PostRegistrationHook.class)).isInstanceOf(EmailVerificationTrigger.class);
            // every message has a schema the editor can show
            assertThat(ctx.getBean(TemplateSchemaRegistry.class).find("VERIFY_EMAIL")).isPresent();
            assertThat(ctx.getBean(TemplateSchemaRegistry.class).all()).hasSize(MailTemplates.allSchemas().size());
        });
    }

    @Test
    void theNotificationPortIsTheAsyncOneEvenThoughTheSyncServiceAlsoImplementsIt() {
        smtp().run(ctx -> {
            assertThat(ctx.getBeansOfType(AuthEmailNotificationPort.class)).hasSize(2);
            assertThat(ctx.getBean(AuthEmailNotificationPort.class)).isInstanceOf(AsyncAuthEmailNotificationPort.class);
        });
    }

    @Test
    void anApplicationNotificationPortWins() {
        smtp().withBean("mine", AuthNotificationPort.class, () -> mock(AuthEmailNotificationPort.class))
                .run(ctx -> assertThat(ctx.getBeansOfType(AsyncAuthEmailNotificationPort.class)).isEmpty());
    }

    @Test
    void verificationOffRemovesTheVerificationPartsOnly() {
        smtp().withPropertyValues("tsk.auth.email-verification.required=OFF").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(EmailVerificationPort.class);
            assertThat(ctx).hasSingleBean(EventMailDispatcher.class);
            assertThat(ctx.getBean(PostRegistrationHook.class)).isNotInstanceOf(EmailVerificationTrigger.class);
        });
    }

    @Test
    void invitationsCanBeSwitchedOff() {
        smtp().withPropertyValues("tsk.auth.email.invitation.enabled=false").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(dev.tsk.auth.mailer.invitation.InvitationService.class);
            assertThat(ctx).hasSingleBean(EmailVerificationPort.class);
        });
    }

    @Test
    void alertsCanBeSwitchedOff() {
        smtp().withPropertyValues("tsk.auth.email.alerts.enabled=false").run(ctx -> {
            assertThat(ctx).doesNotHaveBean(EventMailDispatcher.class);
            assertThat(ctx.getBean(AuthEventPublisher.class)).isNotInstanceOf(CompositeAuthEventPublisher.class);
            assertThat(ctx).hasSingleBean(EmailVerificationPort.class);
        });
    }

    @Test
    void unsubscribeCanBeSwitchedOffForHintOnlyMail() {
        smtp().withPropertyValues("tsk.auth.email.unsubscribe.enabled=false").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(UnsubscribeService.class);
        });
    }

    @Test
    void misconfigurationFailsStartupSayingWhatToSet() {
        smtp().withPropertyValues("tsk.auth.email-verification.url-base=").run(ctx -> {
            assertThat(ctx).hasFailed();
            assertThat(ctx.getStartupFailure()).hasStackTraceContaining("url-base");
        });
        runner.withPropertyValues("tsk.email.provider=smtp", "tsk.email.from-address=noreply@app.test", "spring.mail.host=localhost",
                "tsk.auth.jwt.master-secret=" + SECRET, "tsk.auth.email-verification.url-base=https://app.test").run(ctx -> {
            assertThat(ctx).hasFailed();
            assertThat(ctx.getStartupFailure()).hasStackTraceContaining("unsubscribe.page-url");
        });
    }

    @Test
    void severityOverridesAndDefaultLevelAreReadWhenNotificationsIsAbsent() {
        runner.withPropertyValues("tsk.auth.notifications.severity.pin-changed=CRITICAL", "tsk.auth.notifications.default-email-level=LOW").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            var severity = ctx.getBean(dev.tsk.auth.core.notify.EventSeverityPolicy.class);
            assertThat(severity.severityOf(AuthEventPublisher.EventType.PIN_CHANGED)).isEqualTo(dev.tsk.auth.core.model.EventSeverity.CRITICAL);
            assertThat(ctx.getBean(dev.tsk.auth.core.notify.EmailAlertPolicy.class).defaultThreshold()).isEqualTo(dev.tsk.auth.core.model.EventSeverity.LOW);
        });
    }

    @Test
    void anApplicationSenderIsUsed() {
        smtp().withBean("mine", EmailSender.class, () -> new Fixtures.RecordingSender())
                .run(ctx -> assertThat(ctx.getBean(EmailSender.class).name()).isEqualTo("fake"));
    }
}
