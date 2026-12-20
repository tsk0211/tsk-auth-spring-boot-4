package dev.tsk.auth.provider.oauth2.mapper;

import java.util.Map;

public class GoogleAttributeMapper implements OAuth2AttributeMapper {

    @Override
    public String provider() { return "google"; }

    @Override
    public String extractProviderId(Map<String, Object> attrs) {
        return String.valueOf(attrs.get("sub"));
    }

    @Override
    public String extractEmail(Map<String, Object> attrs) {
        return (String) attrs.get("email");
    }

    @Override
    public String extractName(Map<String, Object> attrs) {
        return (String) attrs.get("name");
    }

    @Override
    public String extractAvatar(Map<String, Object> attrs) {
        return (String) attrs.get("picture");
    }

    // Google reliably sends the standard OIDC email_verified claim on every login (both the
    // OIDC id_token path via CustomOidcUserService and the plain-OAuth2 userinfo path via
    // CustomOAuth2UserService) — safe to trust for account-linking.
    @Override
    public boolean extractEmailVerified(Map<String, Object> attrs) {
        return OAuth2AttributeMapper.parseVerifiedFlag(attrs.get("email_verified"));
    }
}
