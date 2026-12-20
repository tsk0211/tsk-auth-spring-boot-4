package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.security.JwtAuthFilter;
import dev.tsk.auth.core.port.TskAuthFilter;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

/**
 * Security autoconfiguration for tsk-auth.
 *
 * Integration contract for consuming applications:
 *
 *   1. This chain is scoped to {base-path}/** (default /v1/auth/**), /.well-known/**, /oauth/**, /login/oauth2/**
 *      via securityMatcher(). ALL other paths fall through to the consuming app's
 *      own security chain — this module never touches /api/**, /v1/**, etc.
 *
 *      Corollary for anyone adding a controller to this module: it must live under
 *      /auth/ (e.g. /auth/authorization/policies). A path outside the matcher above is
 *      not covered by this chain and — more importantly — never sees JwtAuthFilter,
 *      which is registered in-chain here rather than as a global filter. Such an
 *      endpoint would run with an empty SecurityContext, so every @Authorize on it
 *      denies. That fails closed, but it renders the endpoint unusable in any app that
 *      doesn't happen to wire JwtAuthFilter into its own chain.
 *
 *   2. No @EnableWebSecurity here. The consuming app (or Spring Boot's
 *      SecurityAutoConfiguration) enables web security. Libraries must not own that.
 *
 *   3. The chain is ordered at 10 so the consuming app can register chains at
 *      order > 10 (lower priority) without conflict.
 *
 *   4. Optional filters (API keys, OAuth2) are wired via ObjectProvider so the
 *      chain starts cleanly even when those optional modules are absent.
 */
@AutoConfiguration(afterName = {
    "dev.tsk.auth.autoconfigure.AuthAutoConfiguration",
    "dev.tsk.auth.provider.oauth2.OAuth2AutoConfiguration",
    "dev.tsk.auth.provider.oidc.OidcAutoConfiguration"
})
@ConditionalOnClass(SecurityFilterChain.class)
// Same order as the nested classes these replaced.
@Import({AuthJwtSecurityChainConfiguration.class, AuthOAuth2SecurityChainConfiguration.class,
        AuthDevSecurityChainConfiguration.class})
public class AuthSecurityAutoConfiguration {

    // ── Shared HTTP config (called from both production chains) ──────────

    // CSRF is kept only for the cookie-authenticated token exchange; every other route takes a Bearer header,
    // which a cross-site page cannot set (see the comment on csrf below). The XSRF-TOKEN cookie must be readable
    // by the SPA for the double-submit check, so it is not HttpOnly by design.
    @SuppressWarnings({"java:S4502", "java:S3330"})
    static void applyCommonConfig(
            HttpSecurity http,
            AuthProperties props,
            ObjectProvider<JwtAuthFilter> jwtAuthFilterProvider,
            ObjectProvider<TskAuthFilter> tskAuthFilterProvider,
            SessionCreationPolicy sessionPolicy) throws Exception {

        // Fail startup on an unsafe tsk.auth.security.public-paths entry — see PublicPathsValidator.
        dev.tsk.auth.core.api.ApiPaths api = dev.tsk.auth.core.api.ApiPaths.of(props.getApi().getBasePath());
        PublicPathsValidator.validate(props.getSecurity().getPublicPaths(), api);

        PaymentPaths payments = PaymentPaths.from(http.getSharedObject(org.springframework.context.ApplicationContext.class));
        java.util.List<String> matched = new java.util.ArrayList<>(java.util.List.of(
                api.all(), "/.well-known/**", "/oauth/token", "/login/oauth2/**", "/oauth2/**"));
        matched.addAll(payments.matchers());

        http
            .securityMatcher(matched.toArray(String[]::new))
            // CSRF is disabled everywhere EXCEPT POST {base}/sessions/{id}/tokens: every other route under this
            // matcher is Bearer-token authenticated (Authorization header), which a cross-site
            // form/script cannot set — CSRF is a non-issue there. The token exchange is the one
            // genuinely cookie-authenticated, state-changing route (rotates a session, mints a
            // new access token) and previously relied solely on SameSite=Strict. Adding an
            // explicit double-submit CSRF token here is defense-in-depth on top of that, not a
            // replacement for it. Consuming SPA frontends must read the "XSRF-TOKEN" cookie and
            // echo its value back as an "X-XSRF-TOKEN" header on the token call — Spring's
            // CsrfFilter validates the header against the cookie automatically.
            .csrf(csrf -> csrf
                    .requireCsrfProtectionMatcher(
                            PathPatternRequestMatcher.withDefaults()
                                    .matcher(org.springframework.http.HttpMethod.POST, api.path("/sessions/*/tokens")))
                    .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                    // Plain (non-XOR-masked) handler: the raw value in the cookie must match
                    // exactly what CsrfCookieFilter below causes to be written and what the
                    // client echoes back in the X-XSRF-TOKEN header.
                    .csrfTokenRequestHandler(new org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler())
                    // Keep the token across Bearer-authenticated calls. Spring's default replaces it on every
                    // authentication and clears the XSRF-TOKEN cookie, so the next token exchange from an SPA
                    // failed with 403 after any authenticated API call. The exchange itself is authenticated by
                    // the refresh cookie, not by the Bearer header, so rotating here protects nothing.
                    .sessionAuthenticationStrategy(
                            new org.springframework.security.web.authentication.session.NullAuthenticatedSessionStrategy()))
            .addFilterAfter(new dev.tsk.auth.autoconfigure.security.CsrfCookieFilter(),
                    org.springframework.security.web.csrf.CsrfFilter.class)
            .sessionManagement(sm -> sm.sessionCreationPolicy(sessionPolicy))
            .authorizeHttpRequests(auth -> auth
                    // Gateway webhooks carry no user; each is checked by its provider's own signature instead.
                    .requestMatchers(payments.webhookMatchers()).permitAll()
                    // Registration creates the account, so the caller has none yet. Only POST on the collection:
                    // everything below /accounts/{id} stays authenticated.
                    .requestMatchers(org.springframework.http.HttpMethod.POST, api.path("/accounts")).permitAll()
                    // Username check for a sign-up form: callable before the caller has an account.
                    .requestMatchers(org.springframework.http.HttpMethod.GET, api.path("/usernames/*")).permitAll()
                    // Which sign-in methods a login page can draw: public by nature, nothing in it is secret.
                    .requestMatchers(org.springframework.http.HttpMethod.GET, api.path("/providers")).permitAll()
                    // Logging in is public by nature: start a login, answer its factors, ask for another challenge,
                    // and trade the refresh cookie for a new access token (that last one is the only cookie-authenticated,
                    // state-changing route, hence the CSRF rule above). Listing and ending sessions stay authenticated.
                    .requestMatchers(org.springframework.http.HttpMethod.POST, api.path("/sessions"),
                            api.path("/sessions/passkeys")).permitAll()
                    .requestMatchers(org.springframework.http.HttpMethod.POST,
                            api.path("/sessions/*/factors"), api.path("/sessions/*/challenges"),
                            api.path("/sessions/*/tokens")).permitAll()
                    // Where a login stands (polled by a client waiting on a link or code): keyed by the unguessable login id.
                    .requestMatchers(org.springframework.http.HttpMethod.GET, api.path("/sessions/*")).permitAll()
                    .requestMatchers(
                            // Recovery and verification are unauthenticated by design (a user who can't recover or verify
                            // can't log in usefully); all are rate-limited, start with a generic reply, and answer 503
                            // when the email module is absent. The emailed token travels in the body of a confirmation.
                            api.path("/recoveries"),
                            api.path("/recoveries/confirmations"),
                            api.path("/recoveries/validations"),
                            // Unlocking an account that failed sign-ins locked: its owner cannot sign in, by design.
                            api.path("/account-unlocks"),
                            api.path("/account-unlocks/confirmations"),
                            api.path("/verifications"),
                            api.path("/verifications/confirmations"),
                            // Accepting an account invitation: needs the link token AND the emailed code, so it is public by
                            // design (the person has no account to sign in to yet). 404 without auth-mailer.
                            api.path("/invitations/confirmations"),
                            // One-click unsubscribe from non-critical email (auth-mailer): public because the recipient may
                            // not own an account they can sign in to; authority comes from the signed token. 404 without it.
                            api.path("/notifications/optouts"),
                            "/oauth/token",
                            "/login/oauth2/**",
                            "/oauth2/**",
                            "/.well-known/**"
                    ).permitAll()
                    // Extra public endpoints from tsk.auth.security.public-paths. Sits before the admin/authenticated
                    // rules (first match wins), which is exactly why PublicPathsValidator rejects any pattern that
                    // could also match a protected path.
                    .requestMatchers(PublicPathsValidator.toMatcher(props.getSecurity().getPublicPaths())).permitAll()
                    // identity:user-read ("view any user's profile") gates the admin console —
                    // granted to OWNER/ADMIN's GLOBAL-scope role by default (seeded in the V1
                    // baseline migration), and to any custom global role a consuming app grants
                    // that permission to via RolePermissionPort, without ever touching this matcher.
                    .requestMatchers(api.path("/admin/**")).hasAuthority("identity:user-read")
                    .requestMatchers(
                            api.path("/sessions"),
                            api.path("/sessions/**"),
                            api.path("/accounts/**")
                    ).authenticated()
                    .anyRequest().authenticated()
            );

        // A request with no credentials to the library's own API is a 401, not a redirect to a login page. With the
        // OAuth2 login modules present Spring would otherwise answer 302 -> /login for any client that does not send
        // an HTML Accept header (every fetch/XHR), and a single-page app would follow it to a 404. Registered before
        // oauth2Login so it is tried first; the browser OAuth2 flow itself never reaches an entry point.
        http.exceptionHandling(ex -> ex.defaultAuthenticationEntryPointFor(
                new org.springframework.security.web.authentication.HttpStatusEntryPoint(org.springframework.http.HttpStatus.UNAUTHORIZED),
                PathPatternRequestMatcher.withDefaults().matcher(api.all())));

        // CORS is owned by the service only when enabled. When a gateway / ingress
        // sits in front (cors.enabled=false), the service emits no CORS headers so
        // there is never a duplicate Access-Control-Allow-Origin on the response.
        if (props.getCors().isEnabled()) {
            http.cors(cors -> cors.configurationSource(corsConfigSource(props)));
        } else {
            http.cors(AbstractHttpConfigurer::disable);
        }

        JwtAuthFilter jwtFilter = jwtAuthFilterProvider.getIfAvailable();
        if (jwtFilter != null) {
            http.addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class);
        }
        tskAuthFilterProvider.forEach(filter ->
                http.addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class));
    }

    // ── Shared CORS helper ────────────────────────────────────────────────────

    private static CorsConfigurationSource corsConfigSource(AuthProperties props) {
        AuthProperties.Cors c = props.getCors();
        CorsConfiguration cfg = new CorsConfiguration();
        List<String> origins = c.getAllowedOrigins();
        if (origins == null || origins.isEmpty()) {
            throw new IllegalStateException(
                "[tsk-auth] tsk.auth.cors.enabled=true but tsk.auth.cors.allowed-origins is empty. " +
                "Refusing to fall back to a wildcard origin (\"*\") — combined with " +
                "allow-credentials, that would let any website make authenticated requests against " +
                "this API. Set tsk.auth.cors.allowed-origins to your real frontend origin(s), or " +
                "set tsk.auth.cors.enabled=false if a gateway/ingress in front already owns CORS.");
        }
        cfg.setAllowedOrigins(origins);
        cfg.setAllowedMethods(c.getAllowedMethods());
        cfg.setAllowedHeaders(c.getAllowedHeaders());
        cfg.setAllowCredentials(c.isAllowCredentials());
        cfg.setMaxAge(c.getMaxAge());

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", cfg);
        return source;
    }

    /**
     * Shared CORS source for the consuming app's own security chains.
     *
     * Exposed only when tsk.auth.cors.enabled=true (default). When a gateway /
     * ingress owns CORS the operator sets tsk.auth.cors.enabled=false — this bean
     * then disappears, so the app chain can skip CORS and avoid a duplicate header.
     *
     * Usage in the consuming app's SecurityFilterChain:
     *   .cors(cors -> cors.configurationSource(tskAuthCorsConfigurationSource))
     */
    @Bean
    @ConditionalOnProperty(prefix = "tsk.auth.cors", name = "enabled",
            havingValue = "true", matchIfMissing = true)
    @ConditionalOnMissingBean(name = "tskAuthCorsConfigurationSource")
    public CorsConfigurationSource tskAuthCorsConfigurationSource(AuthProperties props) {
        return corsConfigSource(props);
    }
}
