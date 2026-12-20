package dev.tsk.auth.mailer;

import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.EmailTemplateStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.mailer.template.TskEmailTemplateAdminController;
import dev.tsk.auth.mailer.template.EmailTemplateAdminApi;
import dev.tsk.auth.mailer.template.EmailTemplateAdminService;
import dev.tsk.auth.mailer.template.StoreTemplateSource;
import dev.tsk.email.sender.EmailSender;
import dev.tsk.email.template.Branding;
import dev.tsk.email.template.ChainedTemplateSource;
import dev.tsk.email.template.TemplateSchemaRegistry;
import dev.tsk.email.template.TemplateSource;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import java.time.Clock;

@Configuration(proxyBeanMethods = false)
@ConditionalOnBean({EmailTemplateStore.class, UserStore.class})
class MailerTemplateAdminConfiguration {

    @Bean
    @ConditionalOnMissingBean(EmailTemplateAdminService.class)
    public EmailTemplateAdminService tskAuthEmailTemplateAdminService(
            EmailTemplateStore store, TemplateSchemaRegistry schemas, ObjectProvider<TemplateSource> sources,
            MailRenderer renderer, AuthMailService mail, EmailSender sender, Branding branding, UserStore userStore,
            AuthEventPublisher events, StoreTemplateSource liveSource) {
        TemplateSource builtIn = new ChainedTemplateSource(
                sources.orderedStream().filter(s -> !(s instanceof StoreTemplateSource)).toList());
        return new EmailTemplateAdminService(store, schemas, builtIn, renderer.live()::render, mail, sender, branding,
                userStore, events, liveSource, Clock.systemUTC());
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(name = "org.springframework.web.bind.annotation.RestController")
    static class ControllerConfiguration {

        // Not @ConditionalOnBean(EmailTemplateAdminService): this nested class is processed before the enclosing class's beans are
        // registered, so that check always failed and the endpoint never existed. The enclosing class always provides one (ours or the application's).
        @Bean
        @ConditionalOnMissingBean(EmailTemplateAdminApi.class)
        public TskEmailTemplateAdminController tskAuthEmailTemplateAdminController(EmailTemplateAdminService service) {
            return new TskEmailTemplateAdminController(service);
        }
    }
}
