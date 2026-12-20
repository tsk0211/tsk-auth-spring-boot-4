package dev.tsk.auth.provider.oauth2;

import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

import java.util.HashMap;
import java.util.Map;

/**
 * Wraps DefaultOidcUser to inject our internal userId (and the provider and new-user flag of this login) into
 * getAttributes() so OAuth2SuccessHandler can find them the same way as in the plain OAuth2 flow.
 */
public class CustomOidcUser extends DefaultOidcUser {

    private final Map<String, Object> extra;

    public CustomOidcUser(OidcUser delegate, String userId, String provider, boolean newUser) {
        super(delegate.getAuthorities(), delegate.getIdToken(),
              delegate.getUserInfo() != null ? delegate.getUserInfo() : null);
        this.extra = Map.of(
                OAuth2SuccessHandler.ATTR_USER_ID, userId,
                OAuth2SuccessHandler.ATTR_PROVIDER, provider,
                OAuth2SuccessHandler.ATTR_NEW_USER, newUser);
    }

    @Override
    public Map<String, Object> getAttributes() {
        Map<String, Object> attrs = new HashMap<>(super.getAttributes());
        attrs.putAll(extra);
        return attrs;
    }

    @Override
    @SuppressWarnings("unchecked")
    public <A> A getAttribute(String name) {
        if (extra.containsKey(name)) return (A) extra.get(name);
        return super.getAttribute(name);
    }
}
