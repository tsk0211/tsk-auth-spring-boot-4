package dev.tsk.auth.mailer;

import dev.tsk.auth.core.port.NotificationPreferenceStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.mailer.support.Tokens;
import dev.tsk.auth.mailer.unsubscribe.TskOptOutController;
import dev.tsk.auth.mailer.unsubscribe.OptOutApi;
import dev.tsk.auth.mailer.unsubscribe.UnsubscribeService;
import dev.tsk.auth.mailer.unsubscribe.UnsubscribeTokens;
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
@ConditionalOnProperty(prefix = "tsk.auth.email.unsubscribe", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnProperty(prefix = "tsk.auth.jwt", name = "master-secret")
class MailerUnsubscribeConfiguration {

    @Bean
    @ConditionalOnMissingBean(UnsubscribeTokens.class)
    public UnsubscribeTokens tskAuthUnsubscribeTokens(Environment env) {
        return new UnsubscribeTokens(Tokens.deriveKey(env.getProperty("tsk.auth.jwt.master-secret"), MailerAutoConfiguration.PURPOSE_UNSUBSCRIBE), Clock.systemUTC());
    }

    @Bean
    @ConditionalOnBean({NotificationPreferenceStore.class, UserStore.class})
    @ConditionalOnMissingBean(UnsubscribeService.class)
    public UnsubscribeService tskAuthUnsubscribeService(UnsubscribeTokens tokens, NotificationPreferenceStore preferences, UserStore userStore) {
        return new UnsubscribeService(tokens, preferences, userStore, Clock.systemUTC());
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(name = "org.springframework.web.bind.annotation.RestController")
    static class ControllerConfiguration {

        // Not @ConditionalOnBean(UnsubscribeService): this nested class is processed before the enclosing class's beans are
        // registered, so that check always failed and the endpoint never existed. The service exists whenever its own stores do.
        @Bean
        @ConditionalOnBean({NotificationPreferenceStore.class, UserStore.class})
        @ConditionalOnMissingBean(OptOutApi.class)
        public TskOptOutController tskAuthOptOutController(UnsubscribeService service) {
            return new TskOptOutController(service);
        }
    }
}
