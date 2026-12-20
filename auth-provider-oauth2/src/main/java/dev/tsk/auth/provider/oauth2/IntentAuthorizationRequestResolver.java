package dev.tsk.auth.provider.oauth2;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

/**
 * Builds the redirect to the provider the way Spring does, plus two things: the configured {@code prompt}
 * parameter (default {@code select_account}), and the {@link OAuthIntent} the caller asked for, kept in the
 * authorization request so the callback knows whether this was a login or a sign-up.
 *
 * The client registrations are looked up on first use, so this bean does not depend on when Spring Boot registers them.
 */
public class IntentAuthorizationRequestResolver implements OAuth2AuthorizationRequestResolver {

    private final ObjectProvider<ClientRegistrationRepository> registrations;
    private final String prompt;
    private final String authorizationBase;
    private volatile OAuth2AuthorizationRequestResolver delegate;

    /** @param prompt blank to send no {@code prompt} parameter */
    public IntentAuthorizationRequestResolver(ObjectProvider<ClientRegistrationRepository> registrations,
                                              String prompt, String authorizationBase) {
        this.registrations = registrations;
        this.prompt = prompt;
        this.authorizationBase = authorizationBase;
    }

    @Override
    public OAuth2AuthorizationRequest resolve(HttpServletRequest request) {
        return withIntent(delegate().resolve(request), request);
    }

    @Override
    public OAuth2AuthorizationRequest resolve(HttpServletRequest request, String clientRegistrationId) {
        return withIntent(delegate().resolve(request, clientRegistrationId), request);
    }

    private static OAuth2AuthorizationRequest withIntent(OAuth2AuthorizationRequest resolved, HttpServletRequest request) {
        if (resolved == null) return null;
        OAuthIntent intent = OAuthIntent.parse(request.getParameter(OAuthIntent.PARAMETER));
        return OAuth2AuthorizationRequest.from(resolved)
                .attributes(attributes -> attributes.put(OAuthIntent.ATTRIBUTE, intent.name()))
                .build();
    }

    private OAuth2AuthorizationRequestResolver delegate() {
        OAuth2AuthorizationRequestResolver d = delegate;
        if (d == null) {
            DefaultOAuth2AuthorizationRequestResolver created = new DefaultOAuth2AuthorizationRequestResolver(
                    registrations.getObject(), authorizationBase);
            if (prompt != null && !prompt.isBlank()) {
                created.setAuthorizationRequestCustomizer(c -> c.additionalParameters(p -> p.put("prompt", prompt)));
            }
            delegate = d = created;
        }
        return d;
    }
}
