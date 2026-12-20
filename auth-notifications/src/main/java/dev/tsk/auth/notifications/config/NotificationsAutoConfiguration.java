package dev.tsk.auth.notifications.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.NotificationPort;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.notifications.controller.TskNotificationController;
import dev.tsk.auth.notifications.controller.NotificationApi;
import dev.tsk.auth.notifications.listener.TskNotificationEventHandler;
import dev.tsk.auth.notifications.publisher.DbNotificationEventPublisher;
import dev.tsk.auth.notifications.repository.JpaNotificationRepository;
import dev.tsk.auth.notifications.store.JpaNotificationStore;
import jakarta.persistence.EntityManager;
import dev.tsk.auth.core.notify.EmailAlertPolicy;
import dev.tsk.auth.core.notify.EventSeverityPolicy;
import dev.tsk.auth.core.port.NotificationPreferenceStore;
import dev.tsk.auth.notifications.support.NotificationFilter;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.core.env.Environment;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.*;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Executor;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Autoconfiguration for the auth-notifications module.
 *
 * When JPA is on the classpath:
 *   - (NotificationsJpaScanAutoConfiguration adds JpaNotificationRepository's package to Spring Boot's repository scan)
 *   - Registers JpaNotificationStore as the NotificationPort bean
 *   - Registers TskNotificationController (REST endpoints at {base}/notifications)
 *
 * When a NotificationPort and a SessionStore exist:
 *   - Registers TskNotificationEventHandler, which stores events that arrive from a broker. The broker modules
 *     (auth-kafka-producer, auth-redis-events, auth-rabbitmq-events) consume their topic, stream, channel or queue
 *     and deliver each event to it.
 *
 * When tsk.auth.notifications.enabled=true and no other AuthEventPublisher (e.g. Kafka)
 * has already been registered:
 *   - Registers DbNotificationEventPublisher — writes events directly to NotificationPort,
 *     no Kafka broker/topic required
 *
 * Override:
 *   - Provide your own NotificationPort bean to replace JpaNotificationStore
 *   - Provide your own TskNotificationEventHandler bean for custom event handling
 *   - Provide your own AuthEventPublisher bean to replace DbNotificationEventPublisher
 *
 * The V5__auth_notifications.sql migration lives under this module's own
 * db/tsk-auth/migration/ resources — the exact classpath location the tskAuthFlyway
 * bean (registered in JpaAdapterAutoConfiguration) scans, so it's picked up automatically
 * from this module's jar without any extra Flyway configuration.
 */
// Before the core, so the database publisher below is registered before the core's no-op fallback (by name order the
// core ran first and this publisher always backed off, so no notification was ever stored).
@AutoConfiguration(beforeName = "dev.tsk.auth.autoconfigure.AuthAutoConfiguration", afterName = {
        // The broker publishers come first, so a broker wins over the database publisher below.
        "dev.tsk.auth.kafka.KafkaProducerAutoConfiguration",
        "dev.tsk.auth.redis.events.RedisEventsAutoConfiguration",
        "dev.tsk.auth.rabbitmq.events.RabbitEventsAutoConfiguration",
        // The store (JPA's or Mongo's) must be registered before the @ConditionalOnBean(NotificationPort) beans below.
        "dev.tsk.auth.adapter.jpa.JpaAdapterAutoConfiguration",
        "dev.tsk.auth.adapter.mongo.MongoAdapterAutoConfiguration"})
public class NotificationsAutoConfiguration {

    /**
     * The JPA-backed store and its repositories. Only here — everything else in this module (the controller,
     * the publisher, the listener, the severity filter) is store-agnostic and works the same on Mongo, whose
     * NotificationPort comes from auth-adapter-mongo. (This whole class used to be switched off when Mongo
     * was on the classpath, so Mongo apps silently got no controller or publisher at all.)
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(EntityManager.class)
    @ConditionalOnMissingClass("org.springframework.data.mongodb.core.MongoTemplate")
    // The repository and entity packages are added to Spring Boot's scans by NotificationsJpaScanAutoConfiguration,
    // which has to run before Hibernate's auto-configuration (this class runs after it).
    static class JpaStoreConfiguration {

        @Bean
        @ConditionalOnMissingBean(NotificationPort.class)
        public NotificationPort jpaNotificationStore(JpaNotificationRepository repo,
                                                     ObjectMapper objectMapper) {
            return new JpaNotificationStore(repo, objectMapper);
        }
    }

    // ── Severity: which events are stored, and who gets emailed ────────────────────

    @Bean
    @ConditionalOnMissingBean(EventSeverityPolicy.class)
    public EventSeverityPolicy eventSeverityPolicy(Environment env) {
        return NotificationSettings.severityPolicy(env);
    }

    @Bean
    @ConditionalOnMissingBean(NotificationFilter.class)
    public NotificationFilter notificationFilter(EventSeverityPolicy policy, Environment env) {
        return new NotificationFilter(policy, NotificationSettings.includeLevelZero(env));
    }

    /** The email-threshold rule. Delivery modules ask it before sending; this module never sends mail itself. */
    @Bean
    @ConditionalOnMissingBean(EmailAlertPolicy.class)
    public EmailAlertPolicy emailAlertPolicy(ObjectProvider<NotificationPreferenceStore> preferences, Environment env) {
        return new EmailAlertPolicy(preferences.getIfAvailable(), NotificationSettings.defaultEmailLevel(env));
    }

    @Bean
    @ConditionalOnBean(NotificationPort.class)
    @ConditionalOnMissingBean(NotificationApi.class)
    public TskNotificationController notificationController(NotificationPort notificationPort,
                                                         ObjectProvider<NotificationPreferenceStore> preferences,
                                                         EmailAlertPolicy emailAlertPolicy) {
        return new TskNotificationController(notificationPort, preferences.getIfAvailable(), emailAlertPolicy);
    }

    // ── Broker events → notifications (any broker module delivers here) ──────────

    @Bean
    @ConditionalOnBean({NotificationPort.class, SessionStore.class})
    @ConditionalOnMissingBean(TskNotificationEventHandler.class)
    public TskNotificationEventHandler tskNotificationEventHandler(NotificationPort notificationPort,
                                                                   SessionStore sessionStore,
                                                                   NotificationFilter filter) {
        return new TskNotificationEventHandler(notificationPort, sessionStore, filter);
    }

    // ── Direct-DB event publisher (Kafka-free path) ───────────────────────────────

    @Bean
    @ConditionalOnMissingBean(name = "tskAuthNotificationExecutor")
    public Executor tskAuthNotificationExecutor() {
        // Small bounded pool: this is fire-and-forget notification storage, not a
        // general-purpose task queue. CallerRunsPolicy is a deliberate safety valve —
        // under a sustained backlog it degrades to synchronous execution on the caller's
        // thread rather than growing the queue unboundedly or dropping notifications.
        return new ThreadPoolExecutor(
                1, 2,
                60L, TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(500),
                new ThreadPoolExecutor.CallerRunsPolicy());
    }

    @Bean
    @ConditionalOnProperty(prefix = "tsk.auth.notifications", name = "enabled", havingValue = "true")
    @ConditionalOnBean(NotificationPort.class)
    @ConditionalOnMissingBean(AuthEventPublisher.class)
    public AuthEventPublisher dbNotificationEventPublisher(
            NotificationPort notificationPort,
            SessionStore     sessionStore,
            Executor         tskAuthNotificationExecutor,
            NotificationFilter filter) {
        return new DbNotificationEventPublisher(notificationPort, sessionStore, tskAuthNotificationExecutor, filter);
    }
}
