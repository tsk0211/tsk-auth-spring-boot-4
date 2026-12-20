package dev.tsk.auth.provider.oauth2;

import dev.tsk.auth.provider.oauth2.mapper.GithubAttributeMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** How GitHub's address list becomes the {@code email} / verified pair the mapper reads. */
class GithubEmailsTest {

    private static Map<String, Object> mail(String address, boolean primary, boolean verified) {
        return Map.of("email", address, "primary", primary, "verified", verified);
    }

    private static Map<String, Object> user(String email) {
        Map<String, Object> m = new HashMap<>();
        m.put("id", 42);
        m.put("login", "octo");
        m.put("email", email); // null when the user keeps it private
        return m;
    }

    private final GithubAttributeMapper mapper = new GithubAttributeMapper();

    @Test
    @DisplayName("private email + verified primary: the primary becomes the email and is verified")
    void privateEmailTakesTheVerifiedPrimary() {
        var out = GithubEmails.enrich(user(null), List.of(mail("a@x.com", false, true), mail("me@x.com", true, true)));
        assertThat(mapper.extractEmail(out)).isEqualTo("me@x.com");
        assertThat(mapper.extractEmailVerified(out)).isTrue();
    }

    @Test
    @DisplayName("public email that is verified in the list: verified, matched case-insensitively")
    void publicVerifiedEmail() {
        var out = GithubEmails.enrich(user("Me@X.com"), List.of(mail("me@x.com", true, true)));
        assertThat(mapper.extractEmail(out)).isEqualTo("Me@X.com");
        assertThat(mapper.extractEmailVerified(out)).isTrue();
    }

    @Test
    @DisplayName("public email that is only unverified: stays unverified")
    void publicUnverifiedEmail() {
        var out = GithubEmails.enrich(user("me@x.com"), List.of(mail("me@x.com", true, false)));
        assertThat(mapper.extractEmailVerified(out)).isFalse();
    }

    @Test
    @DisplayName("public email that is not in the list at all: not verified (never trust the address alone)")
    void publicEmailMissingFromTheList() {
        var out = GithubEmails.enrich(user("me@x.com"), List.of(mail("other@x.com", true, true)));
        assertThat(mapper.extractEmailVerified(out)).isFalse();
        assertThat(mapper.extractEmail(out)).isEqualTo("me@x.com");
    }

    @Test
    @DisplayName("private email and nothing verified: no email invented, not verified")
    void nothingVerified() {
        var out = GithubEmails.enrich(user(null), List.of(mail("me@x.com", true, false)));
        assertThat(mapper.extractEmail(out)).isNull();
        assertThat(mapper.extractEmailVerified(out)).isFalse();
    }

    @Test
    @DisplayName("a failed call (empty list) behaves exactly as before: unverified")
    void failedCallLeavesTheLoginUnverified() {
        var out = GithubEmails.enrich(user("me@x.com"), List.of());
        assertThat(mapper.extractEmailVerified(out)).isFalse();
    }

    @Test
    @DisplayName("a verified-looking address that is not the primary is not used when GitHub gave none")
    void onlyThePrimaryIsAdopted() {
        var out = GithubEmails.enrich(user(null), List.of(mail("second@x.com", false, true)));
        assertThat(mapper.extractEmail(out)).isNull();
        assertThat(mapper.extractEmailVerified(out)).isFalse();
    }

    @Test
    @DisplayName("GitHub's own attributes can never assert verification: our key is stripped first")
    void providerCannotForgeTheFlag() {
        Map<String, Object> attrs = user("me@x.com");
        attrs.put(GithubEmails.ATTR_EMAIL_VERIFIED, true);
        var out = GithubEmails.enrich(attrs, List.of());
        assertThat(mapper.extractEmailVerified(out)).isFalse();
    }

    @Test
    @DisplayName("malformed list entries are ignored")
    void malformedEntries() {
        Map<String, Object> bad = new HashMap<>();
        bad.put("email", null);
        bad.put("verified", true);
        var out = GithubEmails.enrich(user(null), List.of(bad, Map.of("primary", true, "verified", true)));
        assertThat(mapper.extractEmailVerified(out)).isFalse();
    }
}
