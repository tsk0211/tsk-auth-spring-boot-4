package dev.tsk.auth.provider.oauth2.mapper;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** How each provider's profile becomes an id, email, name and avatar. */
class ProviderMappersTest {

    @Test
    void googleReadsTheStandardClaims() {
        GoogleAttributeMapper m = new GoogleAttributeMapper();
        Map<String, Object> a = Map.of("sub", "123", "email", "a@b.c", "name", "Ann", "picture", "https://p");
        assertThat(m.provider()).isEqualTo("google");
        assertThat(m.extractProviderId(a)).isEqualTo("123");
        assertThat(m.extractEmail(a)).isEqualTo("a@b.c");
        assertThat(m.extractName(a)).isEqualTo("Ann");
        assertThat(m.extractAvatar(a)).isEqualTo("https://p");
    }

    @Test
    void githubFallsBackToTheLoginAndTrustsOnlyCheckedEmails() {
        GithubAttributeMapper m = new GithubAttributeMapper();
        Map<String, Object> a = new HashMap<>(Map.of("id", 42, "login", "octo", "avatar_url", "https://gh", "email", "o@x.io"));
        assertThat(m.provider()).isEqualTo("github");
        assertThat(m.extractProviderId(a)).isEqualTo("42");
        assertThat(m.extractProviderId(Map.of())).isNull();
        assertThat(m.extractName(a)).isEqualTo("octo");
        a.put("name", " ");
        assertThat(m.extractName(a)).isEqualTo("octo");
        a.put("name", "Octo Cat");
        assertThat(m.extractName(a)).isEqualTo("Octo Cat");
        assertThat(m.extractEmail(a)).isEqualTo("o@x.io");
        assertThat(m.extractAvatar(a)).isEqualTo("https://gh");
        assertThat(m.extractEmailVerified(a)).isFalse();
    }

    @Test
    void facebookReadsItsNestedPicture() {
        FacebookAttributeMapper m = new FacebookAttributeMapper();
        Map<String, Object> a = Map.of("id", "fb1", "email", "f@b.c", "name", "Fay",
                "picture", Map.of("data", Map.of("url", "https://fb")));
        assertThat(m.provider()).isEqualTo("facebook");
        assertThat(m.extractProviderId(a)).isEqualTo("fb1");
        assertThat(m.extractEmail(a)).isEqualTo("f@b.c");
        assertThat(m.extractName(a)).isEqualTo("Fay");
        assertThat(m.extractAvatar(a)).isEqualTo("https://fb");
        assertThat(m.extractAvatar(Map.of("picture", Map.of("data", "flat")))).isNull();
        assertThat(m.extractAvatar(Map.of("picture", "https://flat"))).isNull();
        assertThat(m.extractAvatar(Map.of())).isNull();
    }

    @Test
    void anyOtherOidcIssuerUsesSubAndBuildsANameFromItsParts() {
        TskAttributeMapper m = new TskAttributeMapper("okta");
        assertThat(m.provider()).isEqualTo("okta");
        assertThat(m.extractProviderId(Map.of("sub", "s1", "id", "i1"))).isEqualTo("s1");
        assertThat(m.extractProviderId(Map.of("id", 7))).isEqualTo("7");
        assertThat(m.extractName(Map.of("name", "Full Name"))).isEqualTo("Full Name");
        assertThat(m.extractName(Map.of("name", " ", "given_name", "Ann", "family_name", "Lee"))).isEqualTo("Ann Lee");
        assertThat(m.extractName(Map.of("given_name", "Ann"))).isEqualTo("Ann");
        assertThat(m.extractName(Map.of("preferred_username", "ann.l"))).isEqualTo("ann.l");
        assertThat(m.extractEmail(Map.of("email", "a@o.k"))).isEqualTo("a@o.k");
        assertThat(m.extractAvatar(Map.of("picture", "https://o"))).isEqualTo("https://o");
        assertThat(m.extractEmailVerified(Map.of("email_verified", true))).isTrue();
        assertThat(m.extractEmailVerified(Map.of())).isFalse();
    }
}
