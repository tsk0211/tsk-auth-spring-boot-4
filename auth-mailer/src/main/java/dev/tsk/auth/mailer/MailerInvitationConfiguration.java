package dev.tsk.auth.mailer;

import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.mailer.invitation.TskInvitationController;
import dev.tsk.auth.mailer.invitation.InvitationApi;
import dev.tsk.auth.mailer.invitation.InvitationService;
import dev.tsk.auth.core.port.EmailVerificationStore;
import dev.tsk.auth.core.port.PostRegistrationHook;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.mailer.support.Tokens;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import java.time.Clock;

@Configuration(proxyBeanMethods = false)
@ConditionalOnExpression(MailerAutoConfiguration.REAL_PROVIDER)
@ConditionalOnProperty(prefix = "tsk.auth.email.invitation", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnProperty(prefix = "tsk.auth.jwt", name = "master-secret")
@ConditionalOnBean({EmailVerificationStore.class, UserStore.class, CredentialStore.class, UserType.class,
        IdAssigner.class, PostRegistrationHook.class})
class MailerInvitationConfiguration {

    @Bean
    @ConditionalOnMissingBean(InvitationService.class)
    public InvitationService tskAuthInvitationService(UserStore userStore, CredentialStore credentialStore, UserType userType,
                                                      IdAssigner ids, EmailVerificationStore store,
                                                      PostRegistrationHook hook, AuthEventPublisher events, AuthMailService mail,
                                                      EmailVerificationProperties verification, MailerProperties mailer, Environment env,
                                                          org.springframework.beans.factory.ObjectProvider<org.springframework.security.crypto.password.PasswordEncoder> passwordEncoder,
                                                          org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.password.PasswordPolicy> passwordPolicy) {
        // The shared encoder from tsk-auth's auto-configuration; BCrypt at cost 12 (the stored format) without it.
        InvitationService service = new InvitationService(userStore, credentialStore, userType, ids, store, hook, events, mail,
                verification, mailer, Tokens.deriveKey(env.getProperty("tsk.auth.jwt.master-secret"), MailerAutoConfiguration.PURPOSE_CODE), Clock.systemUTC(),
                passwordEncoder.getIfAvailable(() -> new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12)));
        passwordPolicy.ifAvailable(service::setPasswordPolicy);
        return service;
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(name = "org.springframework.web.bind.annotation.RestController")
    static class ControllerConfiguration {

        // Not @ConditionalOnBean(InvitationService): this nested class is processed before the enclosing class's beans are
        // registered, so that check always failed and the endpoint never existed. The enclosing class always provides one (ours or the application's).
        @Bean
        @ConditionalOnMissingBean(InvitationApi.class)
        public TskInvitationController tskAuthInvitationController(InvitationService service) {
            return new TskInvitationController(service);
        }
    }
}
