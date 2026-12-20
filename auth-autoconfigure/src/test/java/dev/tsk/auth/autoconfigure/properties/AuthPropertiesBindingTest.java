package dev.tsk.auth.autoconfigure.properties;

import dev.tsk.auth.autoconfigure.AuthProperties;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** The tsk.auth.* settings for sessions, rate limits, Kafka and machine clients bind under the names the docs give. */
class AuthPropertiesBindingTest {

    private static AuthProperties bind(Map<String, String> values) {
        return new Binder(new MapConfigurationPropertySource(values)).bindOrCreate("tsk.auth", AuthProperties.class);
    }

    @Test
    void theDefaults() {
        AuthProperties p = bind(Map.of());
        assertThat(p.getSession().getMaxConcurrent()).isEqualTo(10);
        assertThat(p.getSession().getReuseDetection()).isEqualTo("auto");
        assertThat(p.getSession().getLockoutMaxAttempts()).isEqualTo(5);
        assertThat(p.getRateLimit().getLoginStart().getRequests()).isEqualTo(60);
        assertThat(p.getKafka().isEnabled()).isFalse();
        assertThat(p.getKafka().getTopic()).isEqualTo("auth-events");
        assertThat(p.getProviders().getM2m().isApiKeysEnabled()).isFalse();
        assertThat(p.getProviders().getM2m().getMaxApiKeysPerUser()).isEqualTo(10);
        assertThat(p.getApiGatewayUrl()).isNull();
    }

    @Test
    void everySettingBinds() {
        AuthProperties p = bind(Map.ofEntries(
                Map.entry("tsk.auth.api-gateway-url", "https://gw"),
                Map.entry("tsk.auth.session.max-concurrent", "3"),
                Map.entry("tsk.auth.session.reuse-detection", "redis"),
                Map.entry("tsk.auth.session.refresh-reuse-grace", "5s"),
                Map.entry("tsk.auth.session.account-max-failures", "20"),
                Map.entry("tsk.auth.session.account-failure-window", "2h"),
                Map.entry("tsk.auth.session.lockout-max-attempts", "7"),
                Map.entry("tsk.auth.session.lockout-duration", "30m"),
                Map.entry("tsk.auth.session.mfa-max-sends", "4"),
                Map.entry("tsk.auth.session.mfa-send-window", "15m"),
                Map.entry("tsk.auth.session.account-lock.enabled", "false"),
                Map.entry("tsk.auth.rate-limit.login-start.requests", "10"),
                Map.entry("tsk.auth.rate-limit.login-start.window", "30s"),
                Map.entry("tsk.auth.rate-limit.providers.requests", "11"),
                Map.entry("tsk.auth.rate-limit.providers.window", "2m"),
                Map.entry("tsk.auth.rate-limit.username-check.requests", "12"),
                Map.entry("tsk.auth.rate-limit.username-check.window", "3m"),
                Map.entry("tsk.auth.kafka.enabled", "true"),
                Map.entry("tsk.auth.kafka.bootstrap-servers", "kafka:9092"),
                Map.entry("tsk.auth.kafka.topic", "events"),
                Map.entry("tsk.auth.kafka.dlq-topic", "events.DLT"),
                Map.entry("tsk.auth.kafka.max-retries", "5"),
                Map.entry("tsk.auth.kafka.backoff-ms", "250"),
                Map.entry("tsk.auth.providers.m2m.api-keys-enabled", "true"),
                Map.entry("tsk.auth.providers.m2m.client-credentials-enabled", "true"),
                Map.entry("tsk.auth.providers.m2m.max-api-keys-per-user", "2"),
                Map.entry("tsk.auth.providers.m2m.rate-alert-threshold", "500"),
                Map.entry("tsk.auth.providers.m2m.rate-alert-cooldown-minutes", "30"),
                Map.entry("tsk.auth.providers.m2m.allowed-scopes", "orders:read,orders:write")));

        assertThat(p.getApiGatewayUrl()).isEqualTo("https://gw");
        SessionSettings s = p.getSession();
        assertThat(s.getMaxConcurrent()).isEqualTo(3);
        assertThat(s.getReuseDetection()).isEqualTo("redis");
        assertThat(s.getRefreshReuseGrace()).isEqualTo(Duration.ofSeconds(5));
        assertThat(s.getAccountMaxFailures()).isEqualTo(20);
        assertThat(s.getAccountFailureWindow()).isEqualTo(Duration.ofHours(2));
        assertThat(s.getLockoutMaxAttempts()).isEqualTo(7);
        assertThat(s.getLockoutDuration()).isEqualTo(Duration.ofMinutes(30));
        assertThat(s.getMfaMaxSends()).isEqualTo(4);
        assertThat(s.getMfaSendWindow()).isEqualTo(Duration.ofMinutes(15));
        assertThat(s.getAccountLock().isEnabled()).isFalse();
        RateLimitSettings r = p.getRateLimit();
        assertThat(r.getLoginStart().getRequests()).isEqualTo(10);
        assertThat(r.getLoginStart().getWindow()).isEqualTo(Duration.ofSeconds(30));
        assertThat(r.getProviders().getRequests()).isEqualTo(11);
        assertThat(r.getProviders().getWindow()).isEqualTo(Duration.ofMinutes(2));
        assertThat(r.getUsernameCheck().getRequests()).isEqualTo(12);
        assertThat(r.getUsernameCheck().getWindow()).isEqualTo(Duration.ofMinutes(3));
        KafkaSettings k = p.getKafka();
        assertThat(k.isEnabled()).isTrue();
        assertThat(k.getBootstrapServers()).isEqualTo("kafka:9092");
        assertThat(k.getTopic()).isEqualTo("events");
        assertThat(k.getDlqTopic()).isEqualTo("events.DLT");
        assertThat(k.getMaxRetries()).isEqualTo(5);
        assertThat(k.getBackoffMs()).isEqualTo(250);
        M2mSettings m = p.getProviders().getM2m();
        assertThat(m.isApiKeysEnabled()).isTrue();
        assertThat(m.isClientCredentialsEnabled()).isTrue();
        assertThat(m.getMaxApiKeysPerUser()).isEqualTo(2);
        assertThat(m.getRateAlertThreshold()).isEqualTo(500);
        assertThat(m.getRateAlertCooldownMinutes()).isEqualTo(30);
        assertThat(m.getAllowedScopes()).containsExactly("orders:read", "orders:write");
    }

    @Test
    void eachSectionCanBeReplacedWhole() {
        AuthProperties p = new AuthProperties();
        p.setApi(new AuthProperties.Api());
        p.setSecurity(new AuthProperties.Security());
        p.setJwt(new AuthProperties.Jwt());
        p.setCookie(new AuthProperties.Cookie());
        p.setIds(new AuthProperties.Ids());
        p.setClientIp(new AuthProperties.ClientIp());
        p.setUser(new AuthProperties.User());
        p.setProviders(new AuthProperties.Providers());
        p.setRegistration(new AuthProperties.Registration());
        p.setUsernameFilter(new AuthProperties.UsernameFilter());
        p.setGeolocation(new AuthProperties.Geolocation());
        p.setKafka(new AuthProperties.Kafka());
        p.setNotifications(new AuthProperties.Notifications());
        p.setSubscription(new AuthProperties.Subscription());
        p.setCors(new AuthProperties.Cors());
        p.setForgotPassword(new AuthProperties.ForgotPassword());
        p.setBootstrap(new AuthProperties.Bootstrap());
        p.setSession(new AuthProperties.Session());
        p.setRateLimit(new AuthProperties.RateLimit());
        assertThat(p.getApi()).isNotNull();
        assertThat(p.getSecurity()).isNotNull();
        assertThat(p.getJwt()).isNotNull();
        assertThat(p.getCookie()).isNotNull();
        assertThat(p.getIds()).isNotNull();
        assertThat(p.getClientIp()).isNotNull();
        assertThat(p.getUser()).isNotNull();
        assertThat(p.getRegistration()).isNotNull();
        assertThat(p.getUsernameFilter()).isNotNull();
        assertThat(p.getGeolocation()).isNotNull();
        assertThat(p.getNotifications()).isNotNull();
        assertThat(p.getSubscription()).isNotNull();
        assertThat(p.getCors()).isNotNull();
        assertThat(p.getForgotPassword()).isNotNull();
        assertThat(p.getBootstrap()).isNotNull();
    }
}
