package dev.tsk.auth.provider.oauth2;

import dev.tsk.auth.provider.oauth2.ExternalIdentityResolver.Resolution;
import dev.tsk.auth.provider.oauth2.mapper.TskAttributeMapper;
import dev.tsk.auth.provider.oauth2.mapper.OAuth2AttributeMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Handles OIDC logins (Google, etc. with openid scope). Mirrors {@link CustomOAuth2UserService} for
 * OidcUserRequest/OidcUser; the find, link or create decision is {@link ExternalIdentityResolver}'s.
 */
public class CustomOidcUserService implements OAuth2UserService<OidcUserRequest, OidcUser> {

    private static final Logger log = LoggerFactory.getLogger(CustomOidcUserService.class);

    private final OidcUserService delegate = new OidcUserService();
    private final ExternalIdentityResolver resolver;
    private final Map<String, OAuth2AttributeMapper> mappers = new HashMap<>();

    public CustomOidcUserService(ExternalIdentityResolver resolver, List<OAuth2AttributeMapper> mappers) {
        this.resolver = resolver;
        mappers.forEach(m -> this.mappers.put(m.provider(), m));
        log.info("[tsk-auth] CustomOidcUserService initialized with {} mappers", this.mappers.keySet());
    }

    @Override
    public OidcUser loadUser(OidcUserRequest request) throws OAuth2AuthenticationException {
        OidcUser oidcUser = delegate.loadUser(request);
        String provider = request.getClientRegistration().getRegistrationId();
        log.info("[tsk-auth] CustomOidcUserService.loadUser called for provider={}", provider);

        OAuth2AttributeMapper mapper = mappers.getOrDefault(provider, new TskAttributeMapper(provider));
        Map<String, Object> attrs = oidcUser.getAttributes();

        Resolution resolved = resolver.resolve(provider, new ExternalIdentityResolver.Profile(
                mapper.extractProviderId(attrs), mapper.extractEmail(attrs), mapper.extractName(attrs),
                mapper.extractAvatar(attrs), mapper.extractEmailVerified(attrs)), OAuthIntent.current());

        log.info("[tsk-auth] CustomOidcUserService: resolved userId={}", resolved.user().getId());
        return new CustomOidcUser(oidcUser, resolved.user().getId(), provider, resolved.created());
    }
}
