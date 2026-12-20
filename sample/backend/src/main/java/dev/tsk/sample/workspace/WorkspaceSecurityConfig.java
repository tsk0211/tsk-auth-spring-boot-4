package dev.tsk.sample.workspace;

import dev.tsk.auth.autoconfigure.security.JwtAuthFilter;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * SAMPLE ONLY. The library's own security chain covers only the library's own paths; an application's endpoints need a chain
 * of their own. This one asks for a signed-in caller on {@code /app/**} by reading the access token with the library's
 * {@link JwtAuthFilter}, which is all {@code @Authorize} and the audit trail need to know who is calling.
 */
@Configuration
public class WorkspaceSecurityConfig {

    @Bean
    @Order(1)
    public SecurityFilterChain workspaceChain(HttpSecurity http, ObjectProvider<JwtAuthFilter> jwt) throws Exception {
        http.securityMatcher("/app/**")
                .csrf(AbstractHttpConfigurer::disable)   // bearer tokens only, no cookie authenticates these routes
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated());
        JwtAuthFilter filter = jwt.getIfAvailable();
        if (filter != null) http.addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }
}
