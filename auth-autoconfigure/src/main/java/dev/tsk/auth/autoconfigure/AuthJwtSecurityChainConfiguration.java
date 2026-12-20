package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.security.JwtAuthFilter;
import dev.tsk.auth.core.port.TskAuthFilter;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Production chain without OAuth2 — active when spring-security-oauth2-client
 * is NOT on the classpath. Stateless JWT only.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "tsk.auth.security", name = "enabled",
        havingValue = "true", matchIfMissing = true)
@ConditionalOnMissingClass("org.springframework.security.oauth2.client.userinfo.OAuth2UserService")
class AuthJwtSecurityChainConfiguration {

    @Bean("tskAuthSecurityFilterChain")
    @Order(10)
    @ConditionalOnMissingBean(name = "tskAuthSecurityFilterChain")
    public SecurityFilterChain tskAuthSecurityFilterChain(
            HttpSecurity http,
            AuthProperties props,
            ObjectProvider<JwtAuthFilter> jwtAuthFilterProvider,
            ObjectProvider<TskAuthFilter> tskAuthFilterProvider) throws Exception {

        AuthSecurityAutoConfiguration.applyCommonConfig(http, props, jwtAuthFilterProvider, tskAuthFilterProvider,
                SessionCreationPolicy.STATELESS);
        return http.build();
    }
}
