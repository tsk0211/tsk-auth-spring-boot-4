package dev.tsk.auth.provider.oauth2.mapper;

import dev.tsk.auth.provider.oauth2.GithubEmails;

import java.util.Map;

/**
 * GitHub's {@code /user} object carries no verification claim at all, so this mapper never reads one from it.
 * Per-email verified status exists only via {@code GET /user/emails} (scope {@code user:email}); the user service
 * performs that call and records the outcome in {@link GithubEmails#ATTR_EMAIL_VERIFIED}, a key it alone sets
 * (GitHub's own attributes are stripped of it first). Without that attribute (no scope, a failed call) this stays
 * the safe {@code false}, so a login can never auto-link to an existing account by accident.
 */
public class GithubAttributeMapper implements OAuth2AttributeMapper {

    @Override
    public String provider() { return "github"; }

    @Override
    public String extractProviderId(Map<String, Object> attrs) {
        Object id = attrs.get("id");
        return id != null ? String.valueOf(id) : null;
    }

    @Override
    public String extractEmail(Map<String, Object> attrs) {
        return (String) attrs.get("email");
    }

    @Override
    public boolean extractEmailVerified(Map<String, Object> attrs) {
        return Boolean.TRUE.equals(attrs.get(GithubEmails.ATTR_EMAIL_VERIFIED));
    }

    @Override
    public String extractName(Map<String, Object> attrs) {
        String name = (String) attrs.get("name");
        return (name != null && !name.isBlank()) ? name : (String) attrs.get("login");
    }

    @Override
    public String extractAvatar(Map<String, Object> attrs) {
        return (String) attrs.get("avatar_url");
    }
}
