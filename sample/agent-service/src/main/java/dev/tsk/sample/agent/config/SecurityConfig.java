package dev.tsk.sample.agent.config;

import dev.tsk.auth.downstream.GatewayHeaderAuthFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * Security for a service that sits <b>behind the gateway</b>.
 *
 * <p>The gateway validates the token and forwards the identity in the {@code X-User-Id} and
 * {@code X-User-Global-Roles} headers. {@link GatewayHeaderAuthFilter} (from {@code auth-downstream}) turns those
 * into a Spring Security login. There is no token check here, so <b>this service must only be reachable through the
 * gateway</b>: anyone who can call it directly can send those headers themselves. In Docker Compose its port is not
 * published for exactly that reason.
 *
 * <p>The module also offers a default chain, but it backs off as soon as the application declares its own, and we
 * need our own to answer {@code 401} (instead of Spring's default {@code 403}) when no identity arrived.
 */
@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain agentServiceChain(HttpSecurity http, GatewayHeaderAuthFilter gatewayHeaderAuthFilter) throws Exception {
        return http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/actuator/health", "/actuator/health/**").permitAll()
                        .requestMatchers("/api/public/**").permitAll()
                        .anyRequest().authenticated())
                .exceptionHandling(e -> e.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
                .addFilterBefore(gatewayHeaderAuthFilter, UsernamePasswordAuthenticationFilter.class)
                .build();
    }
}
