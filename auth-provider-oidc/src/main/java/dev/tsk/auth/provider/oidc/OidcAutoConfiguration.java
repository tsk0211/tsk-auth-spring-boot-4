package dev.tsk.auth.provider.oidc;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Lazy;
import org.springframework.context.annotation.Primary;
import org.springframework.core.env.Environment;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;

/**
 * Registers external login providers from {@code idp.<id>.*} settings (see {@link IdpRegistrar}) at startup, merged
 * with any statically-configured ones from spring.security.oauth2.client.registration.*.
 *
 * Deliberately UNCONDITIONAL beyond "oauth2-client is on the classpath" — not gated on any
 * provider actually being configured. AuthSecurityAutoConfiguration's
 * AuthOAuth2SecurityChainConfiguration#tskAuthSecurityFilterChain has a hard (non-Optional) dependency on a
 * ClientRegistrationRepository bean existing, and that class activates whenever
 * spring-security-oauth2-client is on the classpath — which it always is here — regardless of
 * whether any provider is actually configured. With zero providers configured anywhere (a fully
 * supported, permanent choice — see deploy/ec2/setup-login-providers.sh), nothing else in the
 * stack provides that bean, so this class has to be the one that always does, falling back to an
 * empty repository rather than skipping itself. Previously gated behind
 * @ConditionalOnProperty(oidc[0].id) — that left exactly the "nothing configured" case
 * unsatisfied, which failed application startup entirely (not just OIDC/OAuth2 login) the moment
 * no provider's env vars were set. See the git history on this file for the incident.
 *
 * M-2 fix: if all OIDC providers are unreachable at startup, logs a warning and
 * registers an empty fallback repository instead of crashing the entire app.
 * Set tsk.auth.providers.oidc-strict-startup=true to restore the original fail-fast behavior
 * (only applies when at least one idp.<id> provider was switched on — never fires just because
 * no provider of any kind is set up).
 */
@AutoConfiguration(afterName = "org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration")
@ConditionalOnClass(ClientRegistrationRepository.class)
public class OidcAutoConfiguration {

    private static final Logger log = LoggerFactory.getLogger(OidcAutoConfiguration.class);

    /** Public URL of this API for the provider's redirect URI. Blank: taken from the incoming request ({baseUrl}). */
    @Value("${tsk.auth.api-gateway-url:}")
    private String apiGatewayUrl;

    /** If true, throw on startup when all OIDC providers fail. Default: false (warn + continue). */
    @Value("${tsk.auth.providers.oidc-strict-startup:false}")
    private boolean strictStartup;

    /**
     * Reads {@code idp.*} (properties, YAML and environment variables) and decides which providers are on. Eager on
     * purpose: a provider that is switched on but missing its client secret fails the application at startup, here, rather
     * than on the first login attempt.
     */
    @Bean
    public IdpRegistrar idpRegistrar(Environment environment) {
        return IdpRegistrar.from(environment, apiGatewayUrl);
    }

    /**
     * Named (not typed) {@code @ConditionalOnMissingBean} deliberately — guards only against a
     * second invocation of this same method, not against Boot's own statically-configured
     * {@code ClientRegistrationRepository} (built from {@code spring.security.oauth2.client.
     * registration.*}, e.g. google/github/facebook). That repository, if present, is folded in
     * below via a direct, named {@code beanFactory.getBean(...)} lookup so static and dynamic
     * (tsk.auth.providers.oidc[]) registrations genuinely merge into one repository, as this
     * class's own javadoc promises, instead of the dynamic ones being silently dropped whenever a
     * static one already won the type-based race. {@code @Primary} makes this the unambiguous bean
     * everywhere {@code ClientRegistrationRepository} is injected directly once both exist.
     * <p>
     * {@code @Lazy}, and a try/catch {@code BeanFactory} lookup by Boot's own fixed bean name
     * ({@code "clientRegistrationRepository"} — see {@code OAuth2ClientRegistrationRepositoryConfiguration})
     * rather than an {@code ObjectProvider<ClientRegistrationRepository>} method parameter, both
     * exist to break one specific real failure: once this bean became unconditional (see class
     * javadoc), Spring Security's {@code OAuth2ClientWebMvcSecurityConfiguration} — a
     * {@code WebMvcConfigurer}, eagerly instantiated by {@code WebMvcAutoConfiguration} while
     * assembling its {@code List<WebMvcConfigurer>} — pulls in {@code OAuth2AuthorizedClientManager}
     * pulls in this bean, and the app's own JWT filter needing a WebMvc-produced
     * {@code HandlerExceptionResolver} closed that into a real cycle
     * ({@code BeanCurrentlyInCreationException}) the moment any bean of this type existed at all.
     * {@code @Lazy} means consumers get a proxy instead of forcing eager construction here; the
     * named lookup (identical idiom to {@code AuthSecurityAutoConfiguration}'s own
     * {@code beanFactory.getBean("tskOAuth2UserService", ...)}) avoids this method itself
     * contributing a {@code ClientRegistrationRepository}-typed edge to Spring's static dependency
     * graph in the first place.
     */
    @Bean("oidcClientRegistrationRepository")
    @Primary
    @Lazy
    @ConditionalOnMissingBean(name = "oidcClientRegistrationRepository")
    public ClientRegistrationRepository oidcClientRegistrationRepository(
            IdpRegistrar registrar,
            BeanFactory beanFactory) {
        boolean oidcConfigured = registrar.anyEnabled();
        List<ClientRegistration> registrations = new ArrayList<>(registrar.buildRegistrations());

        ClientRegistrationRepository existing = null;
        try {
            existing = beanFactory.getBean("clientRegistrationRepository", ClientRegistrationRepository.class);
        } catch (Exception ignored) {
            // Nothing statically configured (spring.security.oauth2.client.registration.* empty) — fine.
        }
        if (existing instanceof Iterable<?> existingRegistrations) {
            int staticCount = 0;
            for (Object candidate : existingRegistrations) {
                if (candidate instanceof ClientRegistration clientRegistration) {
                    registrations.add(clientRegistration);
                    staticCount++;
                }
            }
            if (staticCount > 0) {
                log.info("[tsk-auth/oidc] Merged {} statically-configured registration(s) " +
                          "(spring.security.oauth2.client.registration.*) with {} dynamic OIDC " +
                          "provider(s) (idp.*).", staticCount, registrations.size() - staticCount);
            }
        }

        if (registrations.isEmpty()) {
            // Two different reasons to end up here — only the first is ever a startup problem.
            if (oidcConfigured) {
                if (strictStartup) {
                    throw new IllegalStateException(
                            "[tsk-auth/oidc] idp.* providers are switched on but none loaded. " +
                            "Check discovery URLs and credentials. " +
                            "Set tsk.auth.providers.oidc-strict-startup=false to disable this check.");
                }
                log.warn("[tsk-auth/oidc] All idp.* providers that were switched on failed to load. " +
                         "OIDC login is disabled until the next restart. " +
                         "Set tsk.auth.providers.oidc-strict-startup=true to fail fast instead.");
            } else {
                log.debug("[tsk-auth/oidc] No login providers configured (static or OIDC) — " +
                          "credential (email + password) login only. This is a supported, " +
                          "permanent configuration, not an error.");
            }
            return new EmptyClientRegistrationRepository();
        }

        return new InMemoryClientRegistrationRepository(registrations);
    }

    /**
     * Fallback ClientRegistrationRepository that accepts no registrations.
     * Spring Security's InMemoryClientRegistrationRepository throws on an empty list,
     * so we use this minimal implementation as a safe alternative.
     */
    static class EmptyClientRegistrationRepository implements ClientRegistrationRepository,
                                                              Iterable<ClientRegistration> {
        @Override
        public ClientRegistration findByRegistrationId(String registrationId) {
            return null;
        }

        @Override
        public Iterator<ClientRegistration> iterator() {
            return Collections.emptyIterator();
        }
    }
}
