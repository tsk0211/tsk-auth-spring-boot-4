package dev.tsk.auth.provider.oauth2.mapper;

import java.util.Map;

/**
 * Deliberately does NOT override {@link #extractEmailVerified}: the Graph API exposes no
 * verification claim on the fields fetched here. Facebook verifies emails at its own signup
 * time but doesn't surface that as a boolean here, so it isn't a signal this app can check.
 * Inherits the interface's safe {@code false} default — a Facebook login can never auto-link
 * to an existing account.
 */
public class FacebookAttributeMapper implements OAuth2AttributeMapper {

    @Override
    public String provider() { return "facebook"; }

    @Override
    public String extractProviderId(Map<String, Object> attrs) {
        return (String) attrs.get("id");
    }

    @Override
    public String extractEmail(Map<String, Object> attrs) {
        return (String) attrs.get("email");
    }

    @Override
    public String extractName(Map<String, Object> attrs) {
        return (String) attrs.get("name");
    }

    @SuppressWarnings("unchecked")
    @Override
    public String extractAvatar(Map<String, Object> attrs) {
        // Facebook nests picture: { data: { url: "..." } }
        Object picture = attrs.get("picture");
        if (picture instanceof Map<?, ?> pictureMap) {
            Object data = pictureMap.get("data");
            if (data instanceof Map<?, ?> dataMap) {
                return (String) dataMap.get("url");
            }
        }
        return null;
    }
}
