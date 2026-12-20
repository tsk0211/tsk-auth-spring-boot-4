package dev.tsk.auth.autoconfigure.geolocation;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.autoconfigure.AuthProperties;
import dev.tsk.auth.core.port.IpGeolocationService;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Configuration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;

import java.time.Duration;

/**
 * Registers the IP geolocation service when tsk.auth.geolocation.enabled=true.
 *
 * Default provider: ipapi.co (HTTP, 1000 req/day free).
 * Override by providing your own @Bean IpGeolocationService (e.g. MaxMind GeoIP2).
 *
 * Geolocation calls happen asynchronously in AuthOrchestrator.issueTokens() —
 * a CompletableFuture updates auth_sessions.geolocation_data after the login response
 * is already returned to the client. Never blocks the auth flow.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "tsk.auth.geolocation", name = "enabled", havingValue = "true")
public class GeoIpAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(IpGeolocationService.class)
    public IpGeolocationService ipGeolocationService(AuthProperties props, ObjectMapper objectMapper) {
        Duration cacheTtl = Duration.ofHours(
                props.getGeolocation().getCacheTtlHours());
        return new HttpIpGeolocationService(objectMapper, cacheTtl);
    }
}
