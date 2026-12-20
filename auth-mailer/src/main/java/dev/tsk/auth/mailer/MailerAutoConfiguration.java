package dev.tsk.auth.mailer;

import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.notify.EmailAlertPolicy;
import dev.tsk.auth.core.notify.EventSeverityPolicy;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEmailNotificationPort;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.mailer.invitation.TskInvitationController;
import dev.tsk.auth.mailer.invitation.InvitationApi;
import dev.tsk.auth.mailer.invitation.InvitationService;
import dev.tsk.auth.core.port.EmailTemplateStore;
import dev.tsk.auth.core.port.EmailVerificationPort;
import dev.tsk.auth.core.port.EmailVerificationStore;
import dev.tsk.auth.core.port.NotificationPreferenceStore;
import dev.tsk.auth.core.port.PostRegistrationHook;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.mailer.alert.CompositeAuthEventPublisher;
import dev.tsk.auth.mailer.alert.EventMailDispatcher;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.mailer.mfa.EmailMfaProvider;
import dev.tsk.auth.mailer.mfa.MfaEmailProperties;
import dev.tsk.auth.mailer.support.Tokens;
import dev.tsk.auth.mailer.template.TskEmailTemplateAdminController;
import dev.tsk.auth.mailer.template.EmailTemplateAdminApi;
import dev.tsk.auth.mailer.template.EmailTemplateAdminService;
import dev.tsk.auth.mailer.template.StoreTemplateSource;
import dev.tsk.auth.mailer.unsubscribe.TskOptOutController;
import dev.tsk.auth.mailer.unsubscribe.OptOutApi;
import dev.tsk.auth.mailer.unsubscribe.UnsubscribeService;
import dev.tsk.auth.mailer.unsubscribe.UnsubscribeTokens;
import dev.tsk.auth.mailer.verification.EmailVerificationCleanup;
import dev.tsk.auth.mailer.verification.EmailVerificationService;
import dev.tsk.auth.mailer.verification.EmailVerificationTrigger;
import dev.tsk.email.async.EmailAsyncExecutor;
import dev.tsk.email.sender.EmailSender;
import dev.tsk.email.template.Branding;
import dev.tsk.email.template.ChainedTemplateSource;
import dev.tsk.email.template.EmailLayout;
import dev.tsk.email.template.EmailRenderer;
import dev.tsk.email.template.TemplateSchemaProvider;
import dev.tsk.email.template.TemplateSchemaRegistry;
import dev.tsk.email.template.TemplateSource;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;

import java.time.Clock;
import java.util.EnumMap;
import java.util.Locale;
import java.util.Map;

/**
 * Auto-configuration for auth-mailer. Everything here plugs into an existing seam; nothing in auth-autoconfigure
 * depends on this module:
 *
 * <ul>
 *   <li>{@link AuthNotificationPort}: the bean ForgotPasswordController was already waiting for;</li>
 *   <li>{@link EmailVerificationPort}: what the public verification endpoints call (503 without it);</li>
 *   <li>{@link AuthEventPublisher}: <b>decorated</b>, not replaced, to mail account and security events;</li>
 *   <li>{@link PostRegistrationHook}: <b>decorated</b>, not replaced, to trigger verification.</li>
 * </ul>
 *
 * With {@code tsk.email.provider=none} (the default) only the mail service and the notification port are registered:
 * forgot-password returns its generic 200 and sends nothing, and no verification tokens, endpoints or alert hooks
 * exist, so existing flows behave exactly as before.
 */
@AutoConfiguration(afterName = {
        "dev.tsk.email.autoconfigure.TskEmailAutoConfiguration",
        "dev.tsk.auth.adapter.jpa.JpaAdapterAutoConfiguration",
        "dev.tsk.auth.adapter.mongo.MongoAdapterAutoConfiguration",
        "dev.tsk.auth.notifications.config.NotificationsAutoConfiguration",
        "dev.tsk.auth.autoconfigure.AuthAutoConfiguration"
})
@EnableConfigurationProperties({MailerProperties.class, EmailVerificationProperties.class, MfaEmailProperties.class})
@Import({MailerUnsubscribeConfiguration.class, MailerVerificationConfiguration.class, MailerInvitationConfiguration.class,
        MailerEventMailConfiguration.class, MailerMfaEmailConfiguration.class, MailerTemplateAdminConfiguration.class})
public class MailerAutoConfiguration {

    static final String REAL_PROVIDER = "'${tsk.email.provider:none}'.trim().toLowerCase() != 'none'";
    static final String VERIFICATION_ACTIVE =
            "'${tsk.auth.email-verification.required:SOFT}'.trim().toUpperCase() != 'OFF'";
    static final String PURPOSE_CODE = "tsk-auth/email-verification/code/v1";
    static final String PURPOSE_UNSUBSCRIBE = "tsk-auth/email-unsubscribe/v1";
    static final String PURPOSE_MFA_EMAIL = "tsk-auth/mfa-email-code/v1";

    @Bean
    public static MailerConfigurationValidator tskAuthMailerConfigurationValidator(MailerProperties mailer,
                                                                                   EmailVerificationProperties verification,
                                                                                   Environment env) {
        return new MailerConfigurationValidator(mailer, verification, env);
    }

    // ── Severity and who gets email (auth-notifications supplies these when present) ──

    @Bean
    @ConditionalOnMissingBean(EventSeverityPolicy.class)
    public EventSeverityPolicy tskAuthMailerSeverityPolicy(Environment env) {
        Map<String, String> raw = Binder.get(env).bind("tsk.auth.notifications.severity", Bindable.mapOf(String.class, String.class))
                .orElse(Map.of());
        Map<AuthEventPublisher.EventType, EventSeverity> overrides = new EnumMap<>(AuthEventPublisher.EventType.class);
        raw.forEach((k, v) -> overrides.put(
                AuthEventPublisher.EventType.valueOf(k.trim().toUpperCase(Locale.ROOT).replace('-', '_')),
                EventSeverity.valueOf(v.trim().toUpperCase(Locale.ROOT))));
        return new EventSeverityPolicy(overrides);
    }

    @Bean
    @ConditionalOnMissingBean(EmailAlertPolicy.class)
    public EmailAlertPolicy tskAuthMailerAlertPolicy(ObjectProvider<NotificationPreferenceStore> preferences, Environment env) {
        EventSeverity level = EventSeverity.valueOf(env.getProperty("tsk.auth.notifications.default-email-level", "MEDIUM")
                .trim().toUpperCase(Locale.ROOT));
        return new EmailAlertPolicy(preferences.getIfAvailable(), level);
    }

    // ── Templates ────────────────────────────────────────────────────────────

    @Bean
    public TemplateSchemaProvider tskAuthMailTemplateSchemas() {
        return MailTemplates.schemaProvider();
    }

    /** First in the lookup chain: the published, owner-edited version, if there is one. */
    @Bean
    @Order(0)
    @ConditionalOnBean(EmailTemplateStore.class)
    @ConditionalOnMissingBean(StoreTemplateSource.class)
    public StoreTemplateSource tskAuthStoreTemplateSource(EmailTemplateStore store) {
        return new StoreTemplateSource(store, Clock.systemUTC());
    }

    @Bean
    @ConditionalOnMissingBean(MailRenderer.class)
    public MailRenderer tskAuthMailRenderer(EmailRenderer live, ObjectProvider<TemplateSource> sources, EmailLayout layout,
                                            TemplateSchemaRegistry registry) {
        var builtIn = sources.orderedStream().filter(s -> !(s instanceof StoreTemplateSource)).toList();
        boolean hasStore = sources.orderedStream().anyMatch(s -> s instanceof StoreTemplateSource);
        EmailRenderer builtInRenderer = hasStore ? new EmailRenderer(new ChainedTemplateSource(builtIn), layout, registry) : live;
        return new MailRenderer(live, builtInRenderer);
    }

    // ── Core delivery ────────────────────────────────────────────────────────

    @Bean
    @ConditionalOnMissingBean(AuthMailService.class)
    public AuthMailService tskAuthMailService(EmailSender sender, MailRenderer renderer, Branding branding, MailerProperties props,
                                              EmailVerificationProperties verification, ObjectProvider<UnsubscribeTokens> unsubscribeTokens,
                                              EventSeverityPolicy severities, Environment env) {
        long resetMinutes = env.getProperty("tsk.auth.forgot-password.token-expiry-minutes", Long.class, 15L);
        return new AuthMailService(sender, renderer, branding, props, verification, unsubscribeTokens.getIfAvailable(),
                severities, resetMinutes, Clock.systemUTC());
    }

    /** What forgot-password and the other flows call; sends in the background. @Primary so it wins over the sync service. */
    @Bean
    @Primary
    @ConditionalOnMissingBean(value = AuthNotificationPort.class, ignored = AuthMailService.class)
    public AuthEmailNotificationPort tskAuthEmailNotificationPort(AuthMailService mail, EmailAsyncExecutor executor) {
        return new AsyncAuthEmailNotificationPort(mail, executor);
    }
}
