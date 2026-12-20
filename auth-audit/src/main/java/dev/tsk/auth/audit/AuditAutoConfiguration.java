package dev.tsk.auth.audit;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.audit.web.AuditApi;
import dev.tsk.auth.audit.web.TskAuditController;
import dev.tsk.auth.audit.archive.AuditArchiveSink;
import dev.tsk.auth.audit.archive.AuditRetentionJob;
import dev.tsk.auth.audit.archive.AuditSigner;
import dev.tsk.auth.audit.archive.RetentionSetup;
import dev.tsk.auth.core.audit.AuditCaller;
import dev.tsk.auth.core.audit.AuditTrail;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.ClientIpResolver;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.BeanFactoryAware;
import org.springframework.beans.factory.InitializingBean;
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
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.EnumSet;
import java.util.Locale;
import java.util.Set;

/**
 * The audit trail. Every {@link AuthEventPublisher} bean is wrapped so that each event becomes an audit entry (who, what, to
 * which thing, from where) that a background thread writes to the {@code tsk.auth.audit} log and, when a store exists, to it
 * ({@code tsk_auth_audit_event} for a JPA application, a Mongo collection for the Mongo adapter). Whichever publisher the
 * application uses (the no-op default, Kafka, notifications) keeps working: the audit trail is added to what it does, never
 * instead of it. Administrators read it at {@code GET /admin/audit}; applications record their own actions with
 * {@link AuditTrail} and {@code @Audited}.
 *
 * <p>Writing is asynchronous by default ({@code tsk.auth.audit.async.*}): a request only queues its entry.
 *
 * <p>Off with {@code tsk.auth.audit.enabled=false}; log only with {@code tsk.auth.audit.store=none}; register your own
 * {@link AuditEventStore} bean to keep the trail elsewhere.
 */
@AutoConfiguration(afterName = {
        "dev.tsk.auth.autoconfigure.AuthAutoConfiguration",
        "org.springframework.boot.jdbc.autoconfigure.JdbcTemplateAutoConfiguration",
        "dev.tsk.auth.adapter.jpa.JpaAdapterAutoConfiguration",
        "dev.tsk.auth.adapter.mongo.MongoAdapterAutoConfiguration"})
@ConditionalOnProperty(prefix = "tsk.auth.audit", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(AuditProperties.class)
public class AuditAutoConfiguration {

    /** The JDBC table, when the application has a JdbcTemplate and no other store has been registered (the Mongo adapter registers its own). */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.jdbc.core.JdbcTemplate")
    static class JdbcStoreConfig {

        @Bean
        @ConditionalOnMissingBean(AuditEventStore.class)
        @ConditionalOnBean(org.springframework.jdbc.core.JdbcTemplate.class)
        @ConditionalOnExpression("'${tsk.auth.audit.store:auto}' != 'none'")
        public AuditEventStore tskJdbcAuditEventStore(org.springframework.jdbc.core.JdbcTemplate jdbc, ObjectMapper mapper) {
            return new JdbcAuditEventStore(jdbc, mapper);
        }

        /**
         * Retention: keeps the last N months in the table and moves each older month out, once a month, as an encrypted, signed
         * archive (or deletes it, when no backup is configured). Off by default; see {@link AuditProperties.Retention}.
         */
        @Bean(initMethod = "start", destroyMethod = "stop")
        @ConditionalOnProperty(prefix = "tsk.auth.audit.retention", name = "enabled", havingValue = "true")
        public AuditRetentionJob tskAuditRetentionJob(AuditProperties props, ObjectProvider<AuditEventStore> store,
                                                      ObjectProvider<org.springframework.jdbc.core.JdbcTemplate> jdbc,
                                                      ObjectProvider<AuthEventPublisher> events, ObjectProvider<AuditArchiveSink> sink,
                                                      ObjectProvider<AuditSigner> signer) {
            return RetentionSetup.build(props.getRetention(), "none".equalsIgnoreCase(props.getStore().trim()) ? null : store.getIfAvailable(),
                    jdbc.getIfAvailable(), events.getIfAvailable(() -> e -> { }), sink.getIfAvailable(), signer.getIfAvailable(),
                    java.time.Clock.systemUTC());
        }
    }

    /**
     * Says out loud, once at start-up, that the audit table is not being trimmed. Retention is off by default: the table keeps growing
     * until the operator decides how long to keep it, and a quiet default would be found out only when the disk is full.
     */
    @Bean
    public RetentionNotice tskAuditRetentionNotice(AuditProperties props, ObjectProvider<AuditEventStore> store) {
        return new RetentionNotice(props, store);
    }

    public static class RetentionNotice implements org.springframework.beans.factory.SmartInitializingSingleton {
        private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(RetentionNotice.class);
        private final AuditProperties props;
        private final ObjectProvider<AuditEventStore> store;

        RetentionNotice(AuditProperties props, ObjectProvider<AuditEventStore> store) {
            this.props = props;
            this.store = store;
        }

        @Override
        public void afterSingletonsInstantiated() {
            boolean stored = !"none".equalsIgnoreCase(props.getStore().trim()) && store.getIfAvailable() != null;
            if (stored && !props.getRetention().isEnabled()) {
                log.warn("[tsk-auth/audit] \u26A0 Audit retention is OFF (tsk.auth.audit.retention.enabled=false): audit entries are kept forever and "
                        + "the audit table will keep growing. Set tsk.auth.audit.retention.enabled=true to keep the last {} months in the "
                        + "database and archive the rest (guide, chapter 8).", props.getRetention().getMonths());
            }
        }
    }

    /** Retention switched on without a JDBC datasource cannot work (its register lives in the database): stop at start-up, not a month later. */
    @Bean
    @ConditionalOnProperty(prefix = "tsk.auth.audit.retention", name = "enabled", havingValue = "true")
    public static org.springframework.beans.factory.InitializingBean tskAuditRetentionGuard() {
        return () -> {
            if (!org.springframework.util.ClassUtils.isPresent("org.springframework.jdbc.core.JdbcTemplate", null)) {
                throw new IllegalStateException("[tsk-auth] tsk.auth.audit.retention.enabled=true needs spring-jdbc and a datasource: the "
                        + "register of archived months lives in the database.");
            }
        };
    }

    /** The caller of the current request, for servlet applications. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(name = {"jakarta.servlet.http.HttpServletRequest", "org.springframework.web.servlet.HandlerInterceptor"})
    static class WebConfig {

        @Bean
        @ConditionalOnMissingBean(AuditCaller.Source.class)
        public RequestAuditCaller tskAuditCaller(ObjectProvider<ClientIpResolver> ip, ObjectProvider<IdAssigner> ids) {
            RequestAuditCaller caller = new RequestAuditCaller(ip.getIfAvailable());
            ids.ifAvailable(caller::setIds);
            return caller;
        }

        @Bean
        public AuditInterceptor tskAuditInterceptor(AsyncAuditWriter writer, ObjectProvider<AuditCaller.Source> callers,
                                                    ObjectProvider<IdAssigner> ids, AuditProperties props) {
            AuditInterceptor interceptor = new AuditInterceptor(writer, callers.getIfAvailable(() -> () -> AuditCaller.NONE),
                    AuditInterceptor.Mode.parse(props.getEndpoints()));
            ids.ifAvailable(interceptor::setIds);
            return interceptor;
        }

        @Bean
        public WebMvcConfigurer tskAuditWebConfigurer(AuditInterceptor interceptor) {
            return new WebMvcConfigurer() {
                @Override
                public void addInterceptors(InterceptorRegistry registry) {
                    registry.addInterceptor(interceptor);
                }
            };
        }
    }

    /** The queue and the thread behind every audit write. */
    @Bean
    public AsyncAuditWriter tskAuditWriter(AuditProperties props, ObjectProvider<AuditEventStore> store) {
        boolean storeOff = "none".equalsIgnoreCase(props.getStore().trim());
        AuditProperties.Async async = props.getAsync();
        return new AsyncAuditWriter(() -> storeOff ? null : store.getIfAvailable(), props.isLog(), async.isEnabled(),
                async.getQueueSize(), async.getBatchSize(), async.getFlushIntervalMs(), async.getShutdownWaitMs());
    }

    /** The AUDITOR role, created once. */
    @Bean
    public AuditRoleSeeder tskAuditRoleSeeder(ObjectProvider<RolePermissionPort> roles) {
        return new AuditRoleSeeder(roles);
    }

    /** What an application records its own actions with. */
    @Bean
    @ConditionalOnMissingBean(AuditTrail.class)
    public QueuedAuditTrail tskAuditTrail(AsyncAuditWriter writer, ObjectProvider<AuditCaller.Source> callers,
                                          ObjectProvider<IdAssigner> ids) {
        QueuedAuditTrail trail = new QueuedAuditTrail(writer, callers.getIfAvailable(() -> () -> AuditCaller.NONE));
        ids.ifAvailable(trail::setIds);
        return trail;
    }

    /** {@code store=db} means "I need the table": refuse to start without one, instead of quietly logging only. */
    @Bean
    public static StoreGuard tskAuditStoreGuard(Environment env, ObjectProvider<AuditEventStore> store) {
        return new StoreGuard(env, store);
    }

    @Bean
    public static AuditPostProcessor tskAuditPostProcessor() {
        return new AuditPostProcessor();
    }

    @Bean
    @ConditionalOnMissingBean(AuditApi.class)
    @ConditionalOnBean(AuditEventStore.class)
    @ConditionalOnExpression("'${tsk.auth.audit.store:auto}' != 'none'")
    public TskAuditController tskAuditController(AuditEventStore store, ObjectProvider<AuthEventPublisher> events, AuditProperties props) {
        return new TskAuditController(store, events.getIfAvailable(() -> e -> { }), props.getExportMaxRows());
    }

    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.audit.web.AccountActivityApi.class)
    @ConditionalOnBean(AuditEventStore.class)
    @ConditionalOnExpression("'${tsk.auth.audit.store:auto}' != 'none'")
    public dev.tsk.auth.audit.web.TskAccountActivityController tskAccountActivityController(AuditEventStore store) {
        return new dev.tsk.auth.audit.web.TskAccountActivityController(store);
    }

    public static class StoreGuard implements InitializingBean {
        private final Environment env;
        private final ObjectProvider<AuditEventStore> store;

        StoreGuard(Environment env, ObjectProvider<AuditEventStore> store) {
            this.env = env;
            this.store = store;
        }

        @Override
        public void afterPropertiesSet() {
            String mode = env.getProperty("tsk.auth.audit.store", "auto").trim().toLowerCase(Locale.ROOT);
            if (!Set.of("auto", "db", "none").contains(mode)) {
                throw new IllegalStateException("[tsk-auth] tsk.auth.audit.store must be auto, db or none, not '" + mode + "'.");
            }
            if ("db".equals(mode) && store.getIfAvailable() == null) {
                throw new IllegalStateException("[tsk-auth] tsk.auth.audit.store=db needs a JdbcTemplate (a JPA datasource) "
                        + "and the JPA adapter's migration that creates tsk_auth_audit_event.");
            }
        }
    }

    /** Wraps every {@link AuthEventPublisher}. Static: it must exist before the beans it processes. */
    public static class AuditPostProcessor implements BeanPostProcessor, BeanFactoryAware {
        private BeanFactory beans;
        private Environment env;

        @Override
        public void setBeanFactory(BeanFactory beanFactory) throws BeansException {
            this.beans = beanFactory;
            this.env = beanFactory.getBean(Environment.class);
        }

        @Override
        public Object postProcessAfterInitialization(Object bean, String beanName) throws BeansException {
            if (bean instanceof AuthEventPublisher publisher && !(bean instanceof AuditingAuthEventPublisher)) {
                Set<AuthEventPublisher.EventType> excluded = EnumSet.noneOf(AuthEventPublisher.EventType.class);
                for (String name : env.getProperty("tsk.auth.audit.exclude", String[].class, new String[] {"API_KEY_USED"})) {
                    try {
                        excluded.add(AuthEventPublisher.EventType.valueOf(name.trim().toUpperCase(Locale.ROOT).replace('-', '_')));
                    } catch (IllegalArgumentException ignored) {
                        // an unknown name in the list is not worth stopping the application for
                    }
                }
                AuditingAuthEventPublisher audited = new AuditingAuthEventPublisher(publisher,
                        () -> beans.getBean(AsyncAuditWriter.class), excluded);
                audited.setIds(() -> beans.getBeanProvider(IdAssigner.class).getIfAvailable(IdAssigner::withDefaults));
                audited.setCallers(() -> beans.getBeanProvider(AuditCaller.Source.class).getIfAvailable(() -> () -> AuditCaller.NONE));
                return audited;
            }
            return bean;
        }
    }
}
