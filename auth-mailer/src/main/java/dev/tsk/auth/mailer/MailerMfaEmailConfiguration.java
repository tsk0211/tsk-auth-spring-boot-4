package dev.tsk.auth.mailer;

import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.mailer.mfa.EmailMfaProvider;
import dev.tsk.auth.mailer.mfa.MfaEmailProperties;
import dev.tsk.auth.mailer.support.Tokens;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import java.time.Clock;

@Configuration(proxyBeanMethods = false)
@ConditionalOnExpression(MailerAutoConfiguration.REAL_PROVIDER)
@ConditionalOnProperty(prefix = "tsk.auth.providers.mfa.email", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnProperty(prefix = "tsk.auth.jwt", name = "master-secret")
@ConditionalOnBean({FactorStore.class, AuthNotificationPort.class})
class MailerMfaEmailConfiguration {

    @Bean
    @ConditionalOnMissingBean(EmailMfaProvider.class)
    public EmailMfaProvider tskAuthEmailMfaProvider(FactorStore factors, AuthNotificationPort mail,
                                                    MfaEmailProperties props, Environment env) {
        return new EmailMfaProvider(factors, mail, props,
                Tokens.deriveKey(env.getProperty("tsk.auth.jwt.master-secret"), MailerAutoConfiguration.PURPOSE_MFA_EMAIL), Clock.systemUTC());
    }
}
