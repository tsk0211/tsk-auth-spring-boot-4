package dev.tsk.auth.gateway;

import dev.tsk.auth.core.port.KeyProvider;
import dev.tsk.auth.core.port.TokenService;
import dev.tsk.auth.token.JwtTokenService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.context.annotation.Bean;

/**
 * Auto-configures the TskAuthJwt gateway filter when Spring Cloud Gateway
 * is on the classpath.
 *
 * Bean wiring order:
 *   1. GatewayAuthProperties  — always
 *   2. JwksRemoteKeyProvider  — if tsk.auth.gateway.jwks-url is set AND no KeyProvider bean
 *   3. JwtTokenService        — if no TokenService bean AND a KeyProvider bean is available
 *   4. TskAuthGatewayFilter   — if a TokenService bean is available
 *
 * Override any bean by declaring your own @Bean of the same type.
 */
@AutoConfiguration
@ConditionalOnClass(AbstractGatewayFilterFactory.class)
@EnableConfigurationProperties(GatewayAuthProperties.class)
public class TskAuthGatewayAutoConfiguration {

    // ── Key provider ──────────────────────────────────────────────────────────

    /**
     * Creates a JWKS-backed KeyProvider when:
     *   - tsk.auth.gateway.jwks-url is configured, AND
     *   - no custom KeyProvider bean is present.
     *
     * The provider fetches public keys from the auth service at startup and
     * refreshes them every tsk.auth.gateway.jwks-cache-seconds (default 3600).
     */
    @Bean
    @ConditionalOnMissingBean(KeyProvider.class)
    @ConditionalOnProperty(prefix = "tsk.auth.gateway", name = "jwks-url")
    public JwksRemoteKeyProvider jwksRemoteKeyProvider(GatewayAuthProperties props) {
        return new JwksRemoteKeyProvider(props.getJwksUrl(), props.getJwksCacheSeconds());
    }

    // ── Token service ─────────────────────────────────────────────────────────

    /**
     * Creates a validation-only JwtTokenService when:
     *   - no custom TokenService bean is present, AND
     *   - a KeyProvider bean is available (either the above JwksRemoteKeyProvider
     *     or one supplied by the consuming app).
     *
     * Access expiry and refresh expiry are set to 0 — the gateway only validates,
     * never issues tokens, so these values are unused.
     */
    @Bean
    @ConditionalOnMissingBean(TokenService.class)
    @ConditionalOnBean(KeyProvider.class)
    public JwtTokenService jwtTokenService(KeyProvider keyProvider) {
        return new JwtTokenService(keyProvider, 0L, 0L);
    }

    // ── Identity headers never come from the caller ───────────────────────────

    @Bean
    @ConditionalOnMissingBean(StripIdentityHeadersGlobalFilter.class)
    @ConditionalOnProperty(prefix = "tsk.auth.gateway", name = "strip-identity-headers", havingValue = "true", matchIfMissing = true)
    public StripIdentityHeadersGlobalFilter stripIdentityHeadersGlobalFilter(GatewayAuthProperties props) {
        return new StripIdentityHeadersGlobalFilter(props);
    }

    // ── Gateway filter ────────────────────────────────────────────────────────

    /**
     * Registers the TskAuthJwt filter factory when a TokenService is available.
     * The factory name "TskAuthJwt" is derived from the class name by Spring Cloud
     * Gateway's naming convention (strip "GatewayFilter" suffix → "TskAuth" + "Jwt").
     *
     * Use in application.yml:
     *   spring:
     *     cloud:
     *       gateway:
     *         routes:
     *           - id: some-service
     *             uri: http://some-service
     *             filters:
     *               - TskAuthJwt
     */
    @Bean
    @ConditionalOnMissingBean(TskAuthJwtGatewayFilterFactory.class)
    @ConditionalOnBean(TokenService.class)
    public TskAuthJwtGatewayFilterFactory tskAuthJwtGatewayFilterFactory(TokenService tokenService,
                                                                          GatewayAuthProperties props) {
        return new TskAuthJwtGatewayFilterFactory(tokenService, props);
    }
}
