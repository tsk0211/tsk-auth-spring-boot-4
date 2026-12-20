package dev.tsk.auth.mailer;

import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.EmailVerificationPort;
import dev.tsk.auth.core.port.EmailVerificationStore;
import dev.tsk.auth.core.port.PostRegistrationHook;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.mailer.support.Tokens;
import dev.tsk.auth.mailer.verification.EmailVerificationCleanup;
import dev.tsk.auth.mailer.verification.EmailVerificationService;
import dev.tsk.auth.mailer.verification.EmailVerificationTrigger;
import dev.tsk.email.async.EmailAsyncExecutor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import java.time.Clock;

@Configuration(proxyBeanMethods = false)
@ConditionalOnExpression(MailerAutoConfiguration.REAL_PROVIDER + " and " + MailerAutoConfiguration.VERIFICATION_ACTIVE)
@ConditionalOnBean(EmailVerificationStore.class)
class MailerVerificationConfiguration {

    @Bean
    @ConditionalOnMissingBean(EmailVerificationPort.class)
    public EmailVerificationService tskAuthEmailVerificationService(
            EmailVerificationStore store, UserStore userStore, AttemptTracker attemptTracker,
            AuthEventPublisher eventPublisher, AuthMailService mail, EmailVerificationProperties props,
            EmailAsyncExecutor executor, Environment env) {
        // The handle cookie is limited to the verifications path, which moves with the API base path.
        if (props.getCode().getHandleCookiePath() == null || props.getCode().getHandleCookiePath().isBlank()) {
            props.getCode().setHandleCookiePath(
                    dev.tsk.auth.core.api.ApiPaths.of(env.getProperty(dev.tsk.auth.core.api.ApiPaths.PROPERTY)).path("/verifications"));
        }
        byte[] codeKey = props.sendsCode() ? Tokens.deriveKey(env.getProperty("tsk.auth.jwt.master-secret"), MailerAutoConfiguration.PURPOSE_CODE) : null;
        return new EmailVerificationService(store, userStore, attemptTracker, eventPublisher, mail, props, executor,
                codeKey, Clock.systemUTC());
    }

    @Bean(destroyMethod = "close")
    public EmailVerificationCleanup tskAuthEmailVerificationCleanup(EmailVerificationStore store) {
        return new EmailVerificationCleanup(store);
    }

    /** Wraps whichever PostRegistrationHook the app ends up with (default or its own). */
    @Bean
    public static BeanPostProcessor tskAuthEmailVerificationHookDecorator(
            ObjectProvider<EmailVerificationService> service, ObjectProvider<EmailAsyncExecutor> executor) {
        return new BeanPostProcessor() {
            @Override
            public Object postProcessAfterInitialization(Object bean, String beanName) {
                if (bean instanceof PostRegistrationHook hook && !(bean instanceof EmailVerificationTrigger)) {
                    return new EmailVerificationTrigger(hook, service::getObject, executor::getObject);
                }
                return bean;
            }
        };
    }
}
