package dev.tsk.auth.autoconfigure;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import java.util.List;

/**
 * Dev permit-all chain.
 * Active only when tsk.auth.security.enabled=false.
 * Scoped to the same paths as the production chain — consuming app routes are untouched.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "tsk.auth.security", name = "enabled", havingValue = "false")
class AuthDevSecurityChainConfiguration {

    // Allowed active-profile names for the wildcard-CORS, permit-all dev chain. Anything else
    // (no profile, "prod", "staging", a misconfigured environment, ...) fails startup rather
    // than silently exposing every route with Access-Control-Allow-Origin: * + credentials.
    private static final List<String> ALLOWED_DEV_PROFILES = List.of("dev", "local");

    @Bean("tskAuthSecurityFilterChain")
    @Order(10)
    // CSRF off and wildcard CORS are the point of this dev-only chain, which refuses to start outside a dev or
    // local profile (checked below).
    @SuppressWarnings({"java:S4502", "java:S5122"})
    public SecurityFilterChain tskDevPermitAllChain(
            HttpSecurity http, org.springframework.core.env.Environment env) throws Exception {
        String[] activeProfiles = env.getActiveProfiles();
        boolean isDevProfile = java.util.Arrays.stream(activeProfiles)
                .map(p -> p.toLowerCase(java.util.Locale.ROOT))
                .anyMatch(ALLOWED_DEV_PROFILES::contains);
        if (!isDevProfile) {
            throw new IllegalStateException(
                "[tsk-auth] tsk.auth.security.enabled=false activates a permit-all chain with " +
                "wildcard CORS (any origin, credentials allowed) — this is only safe for local " +
                "development. Active Spring profile(s): " +
                java.util.Arrays.toString(activeProfiles) + ". To proceed, activate a 'dev' or " +
                "'local' Spring profile (spring.profiles.active=dev). To run with security " +
                "properly enabled instead, remove tsk.auth.security.enabled=false and set " +
                "tsk.auth.cors.allowed-origins to your real frontend origin(s).");
        }
        dev.tsk.auth.core.api.ApiPaths api = dev.tsk.auth.core.api.ApiPaths.of(
                env.getProperty(dev.tsk.auth.core.api.ApiPaths.PROPERTY));
        return http
                .securityMatcher(
                        api.all(),
                        "/.well-known/**",
                        "/oauth/token",
                        "/login/oauth2/**",
                        "/oauth2/**"
                )
                .cors(cors -> cors.configurationSource(devOpenCors()))
                .csrf(AbstractHttpConfigurer::disable)
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                .build();
    }

    // Wildcard origins are the purpose of this dev-only source; it is used only by the chain above, which
    // refuses to start outside a dev or local profile.
    @SuppressWarnings("java:S5122")
    private CorsConfigurationSource devOpenCors() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowedOriginPatterns(List.of("*"));
        cfg.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"));
        cfg.setAllowedHeaders(List.of("*"));
        cfg.setAllowCredentials(true);
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", cfg);
        return source;
    }
}
