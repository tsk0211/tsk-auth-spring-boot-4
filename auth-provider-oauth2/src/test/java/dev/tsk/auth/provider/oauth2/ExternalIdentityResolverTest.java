package dev.tsk.auth.provider.oauth2;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.LinkedIdentity;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.IdentityStore;
import dev.tsk.auth.core.port.PostRegistrationHook;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.provider.oauth2.ExternalIdentityResolver.Profile;
import dev.tsk.auth.provider.oauth2.ExternalIdentityResolver.Resolution;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The find / link / create decision for a provider login. Both user services delegate to the resolver, so this is
 * where the rules are pinned down: which accounts a login may attach to, and that a user keeps every provider they
 * have linked.
 */
class ExternalIdentityResolverTest {

    /** A real (in-memory) identity store, so link assertions check state instead of mock calls. */
    static class InMemoryIdentities implements IdentityStore {
        final Map<String, LinkedIdentity> byAccount = new HashMap<>();
        boolean failNextLinkWithConflict;

        @Override public Optional<String> findUserId(String provider, String providerId) {
            return Optional.ofNullable(byAccount.get(provider + "|" + providerId)).map(LinkedIdentity::userId);
        }
        @Override public List<LinkedIdentity> findByUserId(String userId) {
            return byAccount.values().stream().filter(i -> i.userId().equals(userId)).toList();
        }
        @Override public LinkedIdentity link(String userId, String provider, String providerId) {
            if (failNextLinkWithConflict) { failNextLinkWithConflict = false; throw new IdentityConflictException(provider, providerId); }
            LinkedIdentity existing = byAccount.get(provider + "|" + providerId);
            if (existing != null) {
                if (!existing.userId().equals(userId)) throw new IdentityConflictException(provider, providerId);
                return existing;
            }
            LinkedIdentity made = new LinkedIdentity(userId, provider, providerId, Instant.now());
            byAccount.put(provider + "|" + providerId, made);
            return made;
        }
        @Override public void deleteByUserId(String userId) { byAccount.values().removeIf(i -> i.userId().equals(userId)); }
    }

    private UserStore userStore;
    private UserType userType;
    private PostRegistrationHook hook;
    private CredentialStore credentials;
    private InMemoryIdentities identities;
    private ExternalIdentityResolver resolver;

    @BeforeEach
    void setUp() {
        userStore = mock(UserStore.class);
        userType = mock(UserType.class);
        hook = mock(PostRegistrationHook.class);
        credentials = mock(CredentialStore.class);
        identities = new InMemoryIdentities();
        resolver = new ExternalIdentityResolver(userStore, identities, userType, hook,
                new AccountLinkPolicy(credentials, identities));

        when(userType.newUser()).thenAnswer(inv -> new BaseUser());
        when(userStore.save(any(BaseUser.class))).thenAnswer(inv -> {
            BaseUser u = inv.getArgument(0);
            if (u.getId() == null) u.setId("new-" + System.nanoTime());
            return u;
        });
        when(userStore.existsByUsername(anyString())).thenReturn(false);
    }

    private static Profile profile(String providerId, String email, boolean verified) {
        return new Profile(providerId, email, "Some Person", "https://avatar", verified);
    }

    private BaseUser existing(String id, String email, boolean emailVerified) {
        BaseUser u = new BaseUser();
        u.setId(id);
        u.setEmail(email);
        u.setEmailVerified(emailVerified);
        when(userStore.findById(id)).thenReturn(Optional.of(u));
        when(userStore.findByEmail(email)).thenReturn(Optional.of(u));
        return u;
    }

    // ── Signing in ────────────────────────────────────────────────────────────

    @Test
    @DisplayName("an external account that is already linked signs in as that user, with no new account")
    void linkedAccountSignsIn() {
        BaseUser user = existing("u1", "a@example.com", true);
        identities.link("u1", "google", "sub-1");

        Resolution r = resolver.resolve("google", profile("sub-1", "a@example.com", true), OAuthIntent.LOGIN);

        assertThat(r.user()).isSameAs(user);
        assertThat(r.created()).isFalse();
        verify(userType, never()).newUser();
        verify(hook, never()).onRegistered(any());
    }

    @Test
    @DisplayName("signing in refreshes the name and avatar from the provider")
    void signInSyncsProfile() {
        BaseUser user = existing("u1", "a@example.com", true);
        user.setName("Old");
        identities.link("u1", "google", "sub-1");

        resolver.resolve("google", new Profile("sub-1", "a@example.com", "New Name", "https://new", true), OAuthIntent.LOGIN);

        assertThat(user.getName()).isEqualTo("New Name");
        assertThat(user.getAvatar()).isEqualTo("https://new");
        verify(userStore).save(user);
    }

    @Test
    @DisplayName("SECURITY: a suspended account cannot sign in, through any provider")
    void suspendedAccountIsRefused() {
        BaseUser user = existing("u1", "a@example.com", true);
        user.setStatus("SUSPENDED");
        identities.link("u1", "github", "gh-1");

        assertThatThrownBy(() -> resolver.resolve("github", profile("gh-1", "a@example.com", false), OAuthIntent.LOGIN))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode())
                .isEqualTo("account_suspended");
    }

    @Test
    @DisplayName("a link whose user no longer exists is an error, not a silently created second account")
    void staleLinkIsAnError() {
        identities.link("gone", "google", "sub-1");
        when(userStore.findById("gone")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> resolver.resolve("google", profile("sub-1", "a@example.com", true), OAuthIntent.LOGIN))
                .isInstanceOf(OAuth2AuthenticationException.class);
        verify(userType, never()).newUser();
    }

    // ── Linking to an account that was created another way ────────────────────

    @Test
    @DisplayName("a verified password account later signing in with Google keeps its password and gains Google")
    void linkingAddsToWhatTheUserAlreadyHas() {
        existing("u1", "shared@example.com", true);

        Resolution r = resolver.resolve("google", profile("sub-1", "shared@example.com", true), OAuthIntent.LOGIN);

        assertThat(r.created()).isFalse();
        assertThat(r.user().getId()).isEqualTo("u1");
        assertThat(identities.findUserId("google", "sub-1")).contains("u1");
        verify(userType, never()).newUser();
    }

    @Test
    @DisplayName("a second provider is added next to the first, never replacing it")
    void aSecondProviderDoesNotReplaceTheFirst() {
        existing("u1", "shared@example.com", true);
        resolver.resolve("google", profile("sub-1", "shared@example.com", true), OAuthIntent.LOGIN);
        resolver.resolve("microsoft", profile("ms-1", "shared@example.com", true), OAuthIntent.LOGIN);

        assertThat(identities.findByUserId("u1")).extracting(LinkedIdentity::provider)
                .containsExactlyInAnyOrder("google", "microsoft");
        // and the first one still signs in
        assertThat(resolver.resolve("google", profile("sub-1", "shared@example.com", true), OAuthIntent.LOGIN).user().getId()).isEqualTo("u1");
    }

    @Test
    @DisplayName("linking marks the email verified and takes the provider's name and avatar")
    void linkingVerifiesTheEmail() {
        BaseUser user = existing("u1", "shared@example.com", true);
        user.setEmailVerified(true);

        resolver.resolve("google", new Profile("sub-1", "shared@example.com", "Shared", "https://a", true), OAuthIntent.LOGIN);

        assertThat(user.isEmailVerified()).isTrue();
        assertThat(user.getName()).isEqualTo("Shared");
        assertThat(user.getAvatar()).isEqualTo("https://a");
    }

    @Test
    @DisplayName("email matches an existing account but the provider does NOT assert verified -> refused, nothing linked")
    void unverifiedProviderEmailIsRefused() {
        existing("u1", "shared@example.com", true);

        assertThatThrownBy(() -> resolver.resolve("github", profile("gh-1", "shared@example.com", false), OAuthIntent.LOGIN))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode())
                .isEqualTo("account_exists_different_method");

        assertThat(identities.byAccount).isEmpty();
        verify(userType, never()).newUser();
    }

    @Test
    @DisplayName("SECURITY: an UNVERIFIED account with a credential is never claimed, even when the provider asserts verified")
    void unverifiedCredentialAccountIsNotClaimable() {
        existing("attacker-row", "victim@example.com", false);
        when(credentials.findByUserId("attacker-row")).thenReturn(Optional.of(new UserCredential("attacker-row")));

        assertThatThrownBy(() -> resolver.resolve("google", profile("sub-victim", "victim@example.com", true), OAuthIntent.LOGIN))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode())
                .isEqualTo(AccountLinkPolicy.ERROR_CODE);

        assertThat(identities.byAccount).isEmpty();
        verify(userType, never()).newUser();
    }

    @Test
    @DisplayName("an unclaimed shell account (no credential, no linked provider) is claimed by the verified owner of the address")
    void unclaimedShellIsClaimable() {
        existing("shell-1", "admin@example.com", false);
        when(credentials.findByUserId("shell-1")).thenReturn(Optional.empty());

        Resolution r = resolver.resolve("google", profile("sub-admin", "admin@example.com", true), OAuthIntent.LOGIN);

        assertThat(r.user().getId()).isEqualTo("shell-1");
        assertThat(r.user().isEmailVerified()).isTrue();
        assertThat(identities.findUserId("google", "sub-admin")).contains("shell-1");
    }

    @Test
    @DisplayName("an unverified account that already signed in through a provider is not claimable either")
    void unverifiedButAlreadyProviderLinkedIsNotClaimable() {
        existing("row-2", "someone@example.com", false);
        identities.link("row-2", "github", "gh-2");
        when(credentials.findByUserId("row-2")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> resolver.resolve("google", profile("sub-2", "someone@example.com", true), OAuthIntent.LOGIN))
                .isInstanceOf(OAuth2AuthenticationException.class);
        assertThat(identities.findUserId("google", "sub-2")).isEmpty();
    }

    @Test
    @DisplayName("an external account already linked to someone else cannot be taken over by linking")
    void linkConflictIsRefused() {
        BaseUser victim = existing("u1", "shared@example.com", true);
        identities.failNextLinkWithConflict = true;

        assertThatThrownBy(() -> resolver.linkIdentity(victim, "google", "sub-1", "N", null))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .extracting(e -> ((OAuth2AuthenticationException) e).getError().getErrorCode())
                .isEqualTo("account_link_conflict");
    }

    // ── Creating ──────────────────────────────────────────────────────────────

    @Test
    @DisplayName("no email from the provider -> a fresh user on a placeholder address, never asks findByEmail")
    void createsWhenNoEmail() {
        Resolution r = resolver.resolve("google", new Profile("sub-1", null, "New User", null, false), OAuthIntent.SIGNUP);

        assertThat(r.created()).isTrue();
        assertThat(r.user().getEmail()).isEqualTo("google_sub-1@oauth.local");
        assertThat(r.user().isEmailVerified()).isFalse();
        assertThat(identities.findUserId("google", "sub-1")).contains(r.user().getId());
        verify(userStore, never()).findByEmail(anyString());
        verify(hook).onRegistered(r.user());
    }

    @Test
    @DisplayName("unclaimed email + provider-verified -> a fresh, verified user")
    void createsVerifiedUser() {
        when(userStore.findByEmail("new@example.com")).thenReturn(Optional.empty());

        Resolution r = resolver.resolve("google", profile("sub-1", "New@Example.com", true), OAuthIntent.SIGNUP);

        assertThat(r.created()).isTrue();
        assertThat(r.user().getEmail()).isEqualTo("new@example.com");
        assertThat(r.user().isEmailVerified()).isTrue();
        assertThat(r.user().getStatus()).isEqualTo("ACTIVE");
    }

    @Test
    @DisplayName("unclaimed email + provider NOT verified (GitHub-like) -> a fresh, unverified user")
    void createsUnverifiedUser() {
        when(userStore.findByEmail("new@example.com")).thenReturn(Optional.empty());

        Resolution r = resolver.resolve("github", profile("gh-1", "new@example.com", false), OAuthIntent.SIGNUP);

        assertThat(r.created()).isTrue();
        assertThat(r.user().isEmailVerified()).isFalse();
    }

    @Test
    @DisplayName("a newly created user is announced as USER_CREATED under its provider; linking an existing one is IDENTITY_LINKED, not a creation")
    void announcesNewUsersOnly() {
        List<AuthEventPublisher.AuthEvent> seen = new ArrayList<>();
        resolver.setEventPublisher(seen::add);
        existing("u1", "shared@example.com", true);

        resolver.resolve("google", profile("sub-linked", "shared@example.com", true), OAuthIntent.LOGIN);
        // attaching a sign-in method to an account is audited, as its own event, never as a creation
        assertThat(seen).hasSize(1);
        assertThat(seen.get(0).type()).isEqualTo(AuthEventPublisher.EventType.IDENTITY_LINKED);
        assertThat(seen.get(0).userId()).isEqualTo("u1");
        assertThat(seen.get(0).provider()).isEqualTo("google");
        seen.clear();

        Resolution created = resolver.resolve("google", new Profile("sub-new", null, "N", null, false), OAuthIntent.SIGNUP);
        assertThat(seen).hasSize(1);
        assertThat(seen.get(0).type()).isEqualTo(AuthEventPublisher.EventType.USER_CREATED);
        assertThat(seen.get(0).userId()).isEqualTo(created.user().getId());
        assertThat(seen.get(0).provider()).isEqualTo("google");
    }

    @Test
    @DisplayName("a failing event publisher never breaks sign-in")
    void brokenPublisherDoesNotBreakSignIn() {
        resolver.setEventPublisher(e -> { throw new IllegalStateException("kafka down"); });
        assertThat(resolver.resolve("google", new Profile("sub-10", null, "N", null, false), OAuthIntent.SIGNUP).created()).isTrue();
    }

    @Test
    @DisplayName("two simultaneous first logins: the loser's account is removed and the winner's is used")
    void lostCreationRaceUsesTheWinner() {
        BaseUser winner = new BaseUser();
        winner.setId("winner");
        winner.setEmail("google_sub-1@oauth.local");
        identities.byAccount.put("google|sub-1", new LinkedIdentity("winner", "google", "sub-1", Instant.now()));
        when(userStore.findById("winner")).thenReturn(Optional.of(winner));
        // the check ran before the winner linked; by link time it has
        IdentityStore racing = new InMemoryIdentities() {
            boolean first = true;
            @Override public Optional<String> findUserId(String provider, String providerId) {
                if (first) { first = false; return Optional.empty(); }
                return identities.findUserId(provider, providerId);
            }
            @Override public LinkedIdentity link(String userId, String provider, String providerId) {
                throw new IdentityConflictException(provider, providerId);
            }
        };
        ExternalIdentityResolver r = new ExternalIdentityResolver(userStore, racing, userType, hook,
                new AccountLinkPolicy(credentials, racing));

        Resolution resolved = r.resolve("google", new Profile("sub-1", null, "N", null, false), OAuthIntent.SIGNUP);

        assertThat(resolved.user()).isSameAs(winner);
        assertThat(resolved.created()).isFalse();
        verify(userStore).deleteById(anyString());
        verify(hook, never()).onRegistered(any());
    }

    // ── Login vs sign-up: what the person meant decides what may happen ───────

    private static String errorCode(Throwable t) {
        return ((OAuth2AuthenticationException) t).getError().getErrorCode();
    }

    @Test
    @DisplayName("LOGIN with no account never creates one: it fails with account_not_found so the site can offer sign-up")
    void loginWithNoAccountDoesNotCreateOne() {
        when(userStore.findByEmail("new@example.com")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> resolver.resolve("google", profile("sub-1", "new@example.com", true), OAuthIntent.LOGIN))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .satisfies(e -> assertThat(errorCode(e)).isEqualTo("account_not_found"));

        verify(userType, never()).newUser();
        verify(userStore, never()).save(any());
        assertThat(identities.byAccount).isEmpty();
    }

    @Test
    @DisplayName("LOGIN with no email at all and no linked account is also 'no account', not a placeholder user")
    void loginWithoutEmailAndWithoutLinkDoesNotCreateOne() {
        assertThatThrownBy(() -> resolver.resolve("github", new Profile("gh-9", null, "N", null, false), OAuthIntent.LOGIN))
                .satisfies(e -> assertThat(errorCode(e)).isEqualTo("account_not_found"));
        verify(userType, never()).newUser();
    }

    @Test
    @DisplayName("SIGNUP for an external account that is already linked fails with account_exists, and signs nobody in")
    void signupWithALinkedAccountIsRefused() {
        existing("u1", "a@example.com", true);
        identities.link("u1", "google", "sub-1");

        assertThatThrownBy(() -> resolver.resolve("google", profile("sub-1", "a@example.com", true), OAuthIntent.SIGNUP))
                .satisfies(e -> assertThat(errorCode(e)).isEqualTo("account_exists"));
        verify(userStore, never()).save(any());
    }

    @Test
    @DisplayName("SIGNUP with an email that already has an account fails with account_exists and links nothing")
    void signupWithAnExistingEmailIsRefused() {
        existing("u1", "shared@example.com", true);

        assertThatThrownBy(() -> resolver.resolve("google", profile("sub-1", "shared@example.com", true), OAuthIntent.SIGNUP))
                .satisfies(e -> assertThat(errorCode(e)).isEqualTo("account_exists"));

        assertThat(identities.byAccount).isEmpty();
        verify(userType, never()).newUser();
    }

    @Test
    @DisplayName("LOGIN with Google for an account that was made with the sign-up form signs in and links Google (verified email)")
    void loginLinksAnAccountMadeWithThePasswordForm() {
        existing("u1", "form@example.com", true);

        Resolution r = resolver.resolve("google", profile("sub-1", "form@example.com", true), OAuthIntent.LOGIN);

        assertThat(r.user().getId()).isEqualTo("u1");
        assertThat(r.created()).isFalse();
        assertThat(identities.findUserId("google", "sub-1")).contains("u1");
    }

    @Test
    @DisplayName("sign-up applies the same email rules as the sign-up form")
    void signupAppliesTheEmailPolicy() {
        resolver.setEmailPolicy(email -> !email.endsWith("@example.com"));
        when(userStore.findByEmail(anyString())).thenReturn(Optional.empty());

        assertThatThrownBy(() -> resolver.resolve("google", profile("sub-1", "bob@example.com", true), OAuthIntent.SIGNUP))
                .satisfies(e -> assertThat(errorCode(e)).isEqualTo("email_not_allowed"));
        verify(userType, never()).newUser();

        assertThat(resolver.resolve("google", profile("sub-2", "bob@real.org", true), OAuthIntent.SIGNUP).created()).isTrue();
    }

    @Test
    @DisplayName("a provider that sends no email is not run through the email rules (the placeholder address is ours)")
    void noEmailSkipsTheEmailPolicy() {
        resolver.setEmailPolicy(email -> false);
        assertThat(resolver.resolve("github", new Profile("gh-1", null, "N", null, false), OAuthIntent.SIGNUP).created()).isTrue();
    }
}
