package dev.tsk.auth.provider.oauth2;

import dev.tsk.auth.provider.oauth2.ExternalIdentityResolver.Resolution;
import dev.tsk.auth.provider.oauth2.mapper.TskAttributeMapper;
import dev.tsk.auth.provider.oauth2.mapper.OAuth2AttributeMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Handles OAuth2 user info after the provider redirects back: reads the provider's attributes and hands them to
 * {@link ExternalIdentityResolver}, which finds, links or creates our user. Our userId (and which provider this
 * login came through) travel in the returned principal so the success handler can issue the session.
 */
public class CustomOAuth2UserService implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {

    private static final Logger log = LoggerFactory.getLogger(CustomOAuth2UserService.class);

    private final DefaultOAuth2UserService delegate = new DefaultOAuth2UserService();
    private final ExternalIdentityResolver resolver;
    private final Map<String, OAuth2AttributeMapper> mappers = new HashMap<>();
    private final GithubEmails.Client githubEmails;

    public CustomOAuth2UserService(ExternalIdentityResolver resolver, List<OAuth2AttributeMapper> mappers) {
        this(resolver, mappers, GithubEmails.httpClient());
    }

    public CustomOAuth2UserService(ExternalIdentityResolver resolver, List<OAuth2AttributeMapper> mappers,
                                   GithubEmails.Client githubEmails) {
        this.githubEmails = githubEmails;
        this.resolver = resolver;
        mappers.forEach(m -> this.mappers.put(m.provider(), m));
        log.info("[tsk-auth] CustomOAuth2UserService initialized with {} mappers", this.mappers.keySet());
    }

    @Override
    public OAuth2User loadUser(OAuth2UserRequest request) throws OAuth2AuthenticationException {
        String provider = request.getClientRegistration().getRegistrationId();
        log.info("[tsk-auth] CustomOAuth2UserService.loadUser called for provider={}", provider);
        OAuth2User oAuth2User = delegate.loadUser(request);

        OAuth2AttributeMapper mapper = mappers.getOrDefault(provider, new TskAttributeMapper(provider));
        Map<String, Object> attrs = oAuth2User.getAttributes();
        if ("github".equals(provider)) attrs = withGithubEmails(request, attrs);

        Resolution resolved = resolver.resolve(provider, new ExternalIdentityResolver.Profile(
                mapper.extractProviderId(attrs), mapper.extractEmail(attrs), mapper.extractName(attrs),
                mapper.extractAvatar(attrs), mapper.extractEmailVerified(attrs)), OAuthIntent.current());

        Map<String, Object> enriched = new HashMap<>(attrs);
        enriched.put(OAuth2SuccessHandler.ATTR_USER_ID, resolved.user().getId());
        enriched.put(OAuth2SuccessHandler.ATTR_PROVIDER, provider);
        enriched.put(OAuth2SuccessHandler.ATTR_NEW_USER, resolved.created());
        return new DefaultOAuth2User(oAuth2User.getAuthorities(), enriched, OAuth2SuccessHandler.ATTR_USER_ID);
    }

    /**
     * GitHub only: reads the verified addresses so a private email can be found and a verified one recognised.
     * Skipped when the operator removed the {@code user:email} scope; any failure leaves the login unverified.
     */
    private Map<String, Object> withGithubEmails(OAuth2UserRequest request, Map<String, Object> attrs) {
        var scopes = request.getAccessToken().getScopes();
        boolean mayRead = scopes == null || scopes.isEmpty() || scopes.contains(GithubEmails.SCOPE);
        List<Map<String, Object>> emails = mayRead
                ? githubEmails.fetch(request.getAccessToken().getTokenValue())
                : List.of();
        return GithubEmails.enrich(attrs, emails);
    }
}
