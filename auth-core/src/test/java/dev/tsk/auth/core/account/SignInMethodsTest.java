package dev.tsk.auth.core.account;

import dev.tsk.auth.core.model.LinkedIdentity;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.IdentityStore;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SignInMethodsTest {

    private final CredentialStore credentials = mock(CredentialStore.class);
    private final IdentityStore identities = mock(IdentityStore.class);

    private static UserCredential withPassword(String userId) {
        UserCredential c = new UserCredential(userId);
        c.setPasswordHash("$2a$hash");
        return c;
    }

    private static LinkedIdentity linked(String provider) {
        return new LinkedIdentity("u1", provider, provider + "-id", Instant.now());
    }

    @Test
    void aPasswordUserWhoAddedGoogleCanUseBoth() {
        when(credentials.findByUserId("u1")).thenReturn(Optional.of(withPassword("u1")));
        when(identities.findByUserId("u1")).thenReturn(List.of(linked("google")));

        assertThat(new SignInMethods(credentials, identities).of("u1")).containsExactly("password", "google");
    }

    @Test
    void aSocialOnlyUserHasNoPassword() {
        when(credentials.findByUserId("u1")).thenReturn(Optional.empty());
        when(identities.findByUserId("u1")).thenReturn(List.of(linked("google"), linked("github")));

        assertThat(new SignInMethods(credentials, identities).of("u1")).containsExactly("google", "github");
    }

    @Test
    void aCredentialRowWithoutAPasswordDoesNotCountAsOne() {
        when(credentials.findByUserId("u1")).thenReturn(Optional.of(new UserCredential("u1")));
        when(identities.findByUserId("u1")).thenReturn(List.of());

        assertThat(new SignInMethods(credentials, identities).of("u1")).isEmpty();
    }

    @Test
    void aProviderIsListedOnceEvenIfLinkedTwice() {
        when(credentials.findByUserId("u1")).thenReturn(Optional.empty());
        when(identities.findByUserId("u1")).thenReturn(List.of(linked("google"), linked("google")));

        assertThat(new SignInMethods(credentials, identities).of("u1")).containsExactly("google");
    }

    @Test
    void aMissingStoreContributesNothing() {
        assertThat(new SignInMethods(null, null).of("u1")).isEmpty();
    }
}
