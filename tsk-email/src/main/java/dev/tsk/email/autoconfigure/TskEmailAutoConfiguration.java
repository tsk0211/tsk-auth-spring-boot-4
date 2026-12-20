package dev.tsk.email.autoconfigure;

import dev.tsk.email.alert.OwnerAlerts;
import dev.tsk.email.async.EmailAsyncExecutor;
import dev.tsk.email.sender.EmailFailureListener;
import dev.tsk.email.sender.EmailSender;
import dev.tsk.email.sender.NoopEmailSender;
import dev.tsk.email.outbox.AesGcmPayloadSeal;
import dev.tsk.email.outbox.EmailOutbox;
import dev.tsk.email.outbox.EmailOutboxOptions;
import dev.tsk.email.outbox.EmailOutboxSettings;
import dev.tsk.email.outbox.EmailOutboxStore;
import dev.tsk.email.outbox.InMemoryEmailOutboxStore;
import dev.tsk.email.outbox.OutboxEmailSender;
import dev.tsk.email.outbox.ExpiryPolicy;
import dev.tsk.email.outbox.PayloadSeal;
import dev.tsk.email.outbox.RetryPolicy;
import dev.tsk.email.sender.SenderIdentityEmailSender;
import dev.tsk.email.sender.SmtpEmailSender;
import dev.tsk.email.support.EmailAddresses;
import dev.tsk.email.template.Branding;
import dev.tsk.email.template.ClasspathTemplateSource;
import dev.tsk.email.template.TskEmailLayout;
import dev.tsk.email.template.EmailLayout;
import dev.tsk.email.template.EmailRenderer;
import dev.tsk.email.template.FileTemplateSource;
import dev.tsk.email.template.TemplateSchemaProvider;
import dev.tsk.email.template.TemplateSchemaRegistry;
import dev.tsk.email.template.TemplateSource;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.mail.javamail.JavaMailSender;

import java.nio.file.Path;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Wires the sender, the queue and the renderer. Every bean is {@code @ConditionalOnMissingBean}: define
 * your own {@link EmailSender}, {@link EmailLayout}, {@link EmailRenderer} or {@link EmailAsyncExecutor}
 * to replace the default. Extra {@link TemplateSource} beans join the lookup chain in {@code @Order}
 * (lowest number first); the built-in ones sit at 100 (external folder) and 200 (classpath).
 */
@AutoConfiguration(afterName = "org.springframework.boot.mail.autoconfigure.MailSenderAutoConfiguration")
@EnableConfigurationProperties(TskEmailProperties.class)
public class TskEmailAutoConfiguration {

    @Bean(destroyMethod = "close")
    @ConditionalOnMissingBean
    public EmailAsyncExecutor tskEmailAsyncExecutor(TskEmailProperties props) {
        return new EmailAsyncExecutor(props.getThreads(), props.getQueueCapacity());
    }

    /**
     * The fallback outbox store, for {@code tsk.email.outbox.store=memory} or {@code auto} with no durable store.
     * A durable one comes from a tsk-auth adapter: MongoDB is picked by {@code auto}; jpa and redis must be named.
     */
    @Bean
    @ConditionalOnMissingBean(EmailOutboxStore.class)
    @org.springframework.context.annotation.Conditional(OnMemoryOutboxStore.class)
    public EmailOutboxStore tskEmailOutboxStore(TskEmailProperties props) {
        return new InMemoryEmailOutboxStore(props.getQueueCapacity());
    }

    /** Builds and starts the outbox around a transport. */
    static EmailOutbox outbox(EmailSender transport, TskEmailProperties props, ObjectProvider<EmailOutboxStore> stores,
                              ObjectProvider<EmailFailureListener> listener, ObjectProvider<EmailAsyncExecutor> executor) {
        EmailOutboxStore store = stores.getIfAvailable();
        if (store != null && store.getClass() == InMemoryEmailOutboxStore.class) warnNotDurable();
        if (store == null) {
            String name = props.getOutbox().getStore();
            String module = switch (name) {
                case "jpa" -> "auth-adapter-jpa";
                case "mongo" -> "auth-adapter-mongo";
                case "redis" -> "auth-cache (with spring-boot-starter-data-redis)";
                default -> null;
            };
            throw new IllegalStateException("tsk.email.outbox.store=" + name + " has no store: "
                    + (module == null ? "use auto, memory, jpa, mongo or redis, or define an EmailOutboxStore bean."
                                      : "add " + module + " to the application."));
        }
        var o = props.getOutbox();
        RetryPolicy policy = new RetryPolicy(o.getMaxAttempts(), o.getInitialBackoff(), o.getMultiplier(), o.getMaxBackoff());
        EmailOutboxSettings settings = new EmailOutboxSettings(props.getThreads(), o.getBatchSize(), o.getPollInterval(),
                o.getLease(), o.getRetention());
        EmailOutboxOptions options = new EmailOutboxOptions(seal(o, store), expiry(o),
                o.isDirectSendWhenStoreFails() ? executor.getIfAvailable() : null);
        OwnerAlerts alerts = alerts(props.getAlerts(), transport, store);
        EmailOutbox outbox = new EmailOutbox(store, transport, policy, settings,
                both(listener.getIfAvailable(), alerts), Clock.systemUTC(), options);
        if (alerts != null) {
            alerts.start(props.getAlerts().getCheckInterval());
            outbox.attach(alerts);
        }
        outbox.start();
        return outbox;
    }

    /** Mail waiting in memory, password-reset links included, is lost when the application stops. */
    static void warnNotDurable() {
        LoggerFactory.getLogger(TskEmailAutoConfiguration.class).warn("[tsk-email] The email outbox is in memory: "
                + "mail still waiting to be sent, such as password-reset and sign-in links, is lost on restart. "
                + "Add auth-adapter-mongo (picked automatically), or set tsk.email.outbox.store=jpa or redis.");
    }

    private static PayloadSeal seal(TskEmailProperties.Outbox o, EmailOutboxStore store) {
        var e = o.getEncryption();
        if (e.getKey() == null || e.getKey().isBlank()) {
            if (!(store instanceof InMemoryEmailOutboxStore)) {
                LoggerFactory.getLogger(TskEmailAutoConfiguration.class).warn("[tsk-email] The {} outbox store keeps "
                        + "messages, with their codes and links, unencrypted. Set tsk.email.outbox.encryption.key "
                        + "(openssl rand -base64 32) to encrypt them.", store.getClass().getSimpleName());
            }
            return PayloadSeal.NONE;
        }
        return new AesGcmPayloadSeal(e.getKey(), e.getPreviousKeys());
    }

    private static ExpiryPolicy expiry(TskEmailProperties.Outbox o) {
        Map<String, java.time.Duration> byType = new LinkedHashMap<>(ExpiryPolicy.defaults());
        byType.putAll(o.getExpiry());
        return new ExpiryPolicy(byType, o.getDefaultExpiry());
    }

    private static OwnerAlerts alerts(TskEmailProperties.Alerts a, EmailSender transport, EmailOutboxStore store) {
        if (a.getTo() == null || a.getTo().isBlank()) return null;
        if (!EmailAddresses.isValid(a.getTo())) {
            throw new IllegalStateException("tsk.email.alerts.to must be a valid address");
        }
        return new OwnerAlerts(a.getTo(), a.getMinInterval(), a.getBacklog(), transport, store::countWaiting, Clock.systemUTC());
    }

    /** Tells both listeners; one that throws does not keep the other from hearing. */
    private static EmailFailureListener both(EmailFailureListener app, OwnerAlerts alerts) {
        if (alerts == null) return app;
        if (app == null) return alerts;
        return f -> {
            try {
                app.onFailure(f);
            } catch (RuntimeException ignored) {
                // a broken application listener must not silence the owner alerts
            }
            alerts.onFailure(f);
        };
    }

    @Bean
    @ConditionalOnMissingBean
    public Branding tskEmailBranding(TskEmailProperties props) {
        var b = props.getBranding();
        return new Branding(b.getAppName(), b.getAccentColor(), b.getSupportUrl());
    }

    @Bean
    @ConditionalOnMissingBean(EmailLayout.class)
    public EmailLayout tskEmailLayout(Branding branding) {
        return new TskEmailLayout(branding);
    }

    @Bean
    @ConditionalOnMissingBean
    public TemplateSchemaRegistry tskEmailSchemaRegistry(ObjectProvider<TemplateSchemaProvider> providers) {
        return new TemplateSchemaRegistry(providers.orderedStream().toList());
    }

    @Bean
    @Order(200)
    public ClasspathTemplateSource tskEmailClasspathTemplates() {
        return new ClasspathTemplateSource();
    }

    @Bean
    @Order(100)
    @ConditionalOnProperty(prefix = "tsk.email.templates", name = "location")
    public FileTemplateSource tskEmailFileTemplates(TskEmailProperties props) {
        return new FileTemplateSource(Path.of(props.getTemplates().getLocation()));
    }

    @Bean
    @ConditionalOnMissingBean
    public EmailRenderer tskEmailRenderer(ObjectProvider<TemplateSource> sources, EmailLayout layout,
                                          TemplateSchemaRegistry registry) {
        return new EmailRenderer(new dev.tsk.email.template.ChainedTemplateSource(sources.orderedStream().toList()),
                layout, registry);
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(JavaMailSender.class)
    @ConditionalOnProperty(prefix = "tsk.email", name = "provider", havingValue = "smtp")
    static class SmtpConfiguration {

        @Bean(destroyMethod = "close")
        @ConditionalOnMissingBean({EmailSender.class, EmailOutbox.class})
        @ConditionalOnProperty(prefix = "tsk.email", name = "async", havingValue = "true", matchIfMissing = true)
        EmailOutbox tskEmailOutbox(TskEmailProperties props, ObjectProvider<JavaMailSender> mail,
                                   ObjectProvider<EmailOutboxStore> store, ObjectProvider<EmailFailureListener> listener,
                                   ObjectProvider<EmailAsyncExecutor> executor) {
            return outbox(transport(props, mail), props, store, listener, executor);
        }

        @Bean
        @ConditionalOnMissingBean(EmailSender.class)
        EmailSender tskEmailSender(TskEmailProperties props, ObjectProvider<JavaMailSender> mail,
                                   ObjectProvider<EmailOutbox> outbox) {
            return props.isAsync() ? new OutboxEmailSender(outbox.getObject(), "smtp") : transport(props, mail);
        }

        private static EmailSender transport(TskEmailProperties props, ObjectProvider<JavaMailSender> mail) {
            JavaMailSender mailSender = mail.getIfAvailable();
            if (mailSender == null) {
                throw new IllegalStateException("tsk.email.provider=smtp needs a JavaMailSender: set spring.mail.host "
                        + "(and spring.mail.username / spring.mail.password) and add spring-boot-starter-mail.");
            }
            if (!EmailAddresses.isValid(props.getFromAddress())) {
                throw new IllegalStateException("tsk.email.provider=smtp needs tsk.email.from-address set to a valid address "
                        + "(for Gmail it must equal spring.mail.username).");
            }
            return SenderIdentityEmailSender.wrap(
                    new SmtpEmailSender(mailSender, props.getFromAddress(), props.getFromName()), props.getIdentities());
        }
    }

    /** An ordered chain of SMTP accounts with optional daily limits, e.g. {@code smtp:450,ses}. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(JavaMailSender.class)
    @ConditionalOnProperty(prefix = "tsk.email", name = "provider", havingValue = "chain")
    static class ChainConfiguration {

        @Bean(destroyMethod = "close")
        @ConditionalOnMissingBean({EmailSender.class, EmailOutbox.class})
        @ConditionalOnProperty(prefix = "tsk.email", name = "async", havingValue = "true", matchIfMissing = true)
        EmailOutbox tskEmailOutbox(TskEmailProperties props, ObjectProvider<EmailOutboxStore> store,
                                   ObjectProvider<EmailFailureListener> listener, ObjectProvider<EmailAsyncExecutor> executor) {
            return outbox(transport(props), props, store, listener, executor);
        }

        @Bean
        @ConditionalOnMissingBean(EmailSender.class)
        EmailSender tskEmailSender(TskEmailProperties props, ObjectProvider<EmailOutbox> outbox) {
            return props.isAsync() ? new OutboxEmailSender(outbox.getObject(), "chain") : transport(props);
        }

        private static EmailSender transport(TskEmailProperties props) {
            return SenderIdentityEmailSender.wrap(
                    new dev.tsk.email.sender.FailoverEmailSender(EmailChains.links(props)), props.getIdentities());
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "tsk.email", name = "provider", havingValue = "none", matchIfMissing = true)
    static class NoopConfiguration {

        @Bean
        @ConditionalOnMissingBean(EmailSender.class)
        EmailSender tskEmailSender() {
            return new NoopEmailSender();
        }
    }
}
