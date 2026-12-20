package dev.tsk.auth.provider.oauth2.mapper;

import java.util.Map;

/**
 * Fallback mapper for providers without a dedicated implementation.
 * Covers Cognito, generic OIDC, and most standard OpenID Connect providers
 * which follow the standard claim names (sub, email, name, picture).
 */
public class TskAttributeMapper implements OAuth2AttributeMapper {

    private final String providerName;

    public TskAttributeMapper(String providerName) {
        this.providerName = providerName;
    }

    @Override
    public String provider() { return providerName; }

    @Override
    public String extractProviderId(Map<String, Object> attrs) {
        // OIDC standard: sub. Fall back to id.
        Object sub = attrs.get("sub");
        return sub != null ? String.valueOf(sub) : String.valueOf(attrs.get("id"));
    }

    @Override
    public String extractEmail(Map<String, Object> attrs) {
        return (String) attrs.get("email");
    }

    @Override
    public String extractName(Map<String, Object> attrs) {
        String name = (String) attrs.get("name");
        if (name != null && !name.isBlank()) return name;
        // Some providers split name into given_name + family_name
        String given  = (String) attrs.get("given_name");
        String family = (String) attrs.get("family_name");
        if (given != null) return family != null ? given + " " + family : given;
        return (String) attrs.get("preferred_username");
    }

    @Override
    public String extractAvatar(Map<String, Object> attrs) {
        // OIDC standard: picture
        return (String) attrs.get("picture");
    }

    // Most standards-compliant OIDC issuers (Okta/Auth0/Keycloak/Azure AD/Cognito) send
    // email_verified, but it's not spec-guaranteed — parseVerifiedFlag already reads "absent" as
    // false, so an issuer that omits it simply never auto-links, same as GitHub/Facebook below.
    @Override
    public boolean extractEmailVerified(Map<String, Object> attrs) {
        return OAuth2AttributeMapper.parseVerifiedFlag(attrs.get("email_verified"));
    }
}
