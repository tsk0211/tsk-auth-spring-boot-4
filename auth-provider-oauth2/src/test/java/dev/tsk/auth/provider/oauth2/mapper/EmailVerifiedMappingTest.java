package dev.tsk.auth.provider.oauth2.mapper;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Exercises {@code extractEmailVerified} across every shipped mapper — the exact seam that
 * decides whether an OAuth2/OIDC login is allowed to auto-link to an existing account. Covers
 * both the JSON-boolean and stringified-boolean forms a real provider token can hand us, plus
 * Facebook, which must never report verified, and GitHub, which reports it only via the key the user service sets.
 */
class EmailVerifiedMappingTest {

    @Test
    @DisplayName("Google: JSON boolean true -> verified")
    void googleBooleanTrue() {
        assertThat(new GoogleAttributeMapper().extractEmailVerified(Map.of("email_verified", true))).isTrue();
    }

    @Test
    @DisplayName("Google: JSON boolean false -> not verified")
    void googleBooleanFalse() {
        assertThat(new GoogleAttributeMapper().extractEmailVerified(Map.of("email_verified", false))).isFalse();
    }

    @Test
    @DisplayName("Google: stringified \"true\" -> verified (some re-serialization paths stringify claims)")
    void googleStringTrue() {
        assertThat(new GoogleAttributeMapper().extractEmailVerified(Map.of("email_verified", "true"))).isTrue();
    }

    @Test
    @DisplayName("Google: claim absent -> not verified, never assume")
    void googleMissingClaim() {
        assertThat(new GoogleAttributeMapper().extractEmailVerified(Map.of("sub", "123"))).isFalse();
    }

    @Test
    @DisplayName("Generic OIDC (TskAttributeMapper): same parsing as Google")
    void genericOidcHonorsClaim() {
        OAuth2AttributeMapper mapper = new TskAttributeMapper("okta");
        assertThat(mapper.extractEmailVerified(Map.of("email_verified", true))).isTrue();
        assertThat(mapper.extractEmailVerified(Map.of())).isFalse();
    }

    @Test
    @DisplayName("GitHub: never verified, even if attrs somehow carry an email_verified-looking key")
    void githubNeverVerified() {
        // GitHub's real /user object never has this key at all; asserting against a value that
        // WOULD read true elsewhere proves this mapper truly ignores it rather than happening to
        // pass because the key is absent.
        assertThat(new GithubAttributeMapper().extractEmailVerified(Map.of("email_verified", true))).isFalse();
    }

    @Test
    @DisplayName("GitHub: verified only through the attribute the user service sets after reading /user/emails")
    void githubVerifiedOnlyThroughOurAttribute() {
        assertThat(new GithubAttributeMapper().extractEmailVerified(
                Map.of(dev.tsk.auth.provider.oauth2.GithubEmails.ATTR_EMAIL_VERIFIED, true))).isTrue();
        assertThat(new GithubAttributeMapper().extractEmailVerified(
                Map.of(dev.tsk.auth.provider.oauth2.GithubEmails.ATTR_EMAIL_VERIFIED, false))).isFalse();
    }

    @Test
    @DisplayName("Facebook: never verified, same reasoning as GitHub")
    void facebookNeverVerified() {
        assertThat(new FacebookAttributeMapper().extractEmailVerified(Map.of("email_verified", true))).isFalse();
    }

    @Test
    @DisplayName("parseVerifiedFlag: unexpected type (e.g. a number) reads as not verified")
    void parseVerifiedFlagRejectsUnexpectedType() {
        assertThat(OAuth2AttributeMapper.parseVerifiedFlag(1)).isFalse();
        assertThat(OAuth2AttributeMapper.parseVerifiedFlag(null)).isFalse();
    }
}
