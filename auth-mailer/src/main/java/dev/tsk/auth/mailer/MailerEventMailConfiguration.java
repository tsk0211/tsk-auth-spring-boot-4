package dev.tsk.auth.mailer;

import dev.tsk.auth.core.notify.EmailAlertPolicy;
import dev.tsk.auth.core.notify.EventSeverityPolicy;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.EmailVerificationPort;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.mailer.alert.CompositeAuthEventPublisher;
import dev.tsk.auth.mailer.alert.EventMailDispatcher;
import dev.tsk.email.async.EmailAsyncExecutor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import java.time.Clock;

@Configuration(proxyBeanMethods = false)
@ConditionalOnExpression(MailerAutoConfiguration.REAL_PROVIDER)
@ConditionalOnBean(UserStore.class)
@ConditionalOnProperty(prefix = "tsk.auth.email.alerts", name = "enabled", havingValue = "true", matchIfMissing = true)
class MailerEventMailConfiguration {

    @Bean
    @ConditionalOnMissingBean(EventMailDispatcher.class)
    public EventMailDispatcher tskAuthEventMailDispatcher(UserStore userStore, EmailAlertPolicy alertPolicy,
                                                          EventSeverityPolicy severities, AuthMailService mail,
                                                          EmailAsyncExecutor executor, EmailVerificationProperties verification,
                                                          ObjectProvider<EmailVerificationPort> verificationPort) {
        boolean verificationActive = verification.isActive() && verificationPort.getIfAvailable() != null;
        return new EventMailDispatcher(userStore, alertPolicy, severities, mail, executor, verificationActive, Clock.systemUTC());
    }

    /** Wraps every AuthEventPublisher bean so mail is added to, never replaces, what it already does. */
    @Bean
    public static BeanPostProcessor tskAuthEventMailPublisherDecorator(ObjectProvider<EventMailDispatcher> dispatcher) {
        return new BeanPostProcessor() {
            @Override
            public Object postProcessAfterInitialization(Object bean, String beanName) {
                if (bean instanceof AuthEventPublisher publisher && !(bean instanceof CompositeAuthEventPublisher)) {
                    return new CompositeAuthEventPublisher(publisher, dispatcher::getObject);
                }
                return bean;
            }
        };
    }
}
