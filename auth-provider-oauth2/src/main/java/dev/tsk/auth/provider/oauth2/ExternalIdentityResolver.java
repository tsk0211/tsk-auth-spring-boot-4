package dev.tsk.auth.provider.oauth2;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.EmailAddressPolicy;
import dev.tsk.auth.core.port.IdentityStore;
import dev.tsk.auth.core.port.PostRegistrationHook;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.provider.oauth2.util.UsernameGenerator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;

import java.time.Instant;
import java.util.Locale;
import java.util.Optional;

/**
 * Turns "this external account just authenticated" into one of our users: the single place that decides between
 * logging in, linking to an existing account and creating a new one. Both the OAuth2 and the OIDC user services
 * call it, so the two can never disagree.
 *
 * <ol>
 *   <li>The external account is already linked to a user: that user signs in.</li>
 *   <li>Otherwise an account with the same email exists: the external account is <b>linked</b> to it, but only when
 *       the provider asserts the email is verified <em>and</em> {@link AccountLinkPolicy} says the account's
 *       ownership of the address is established (a matching email alone proves ownership of nothing).</li>
 *   <li>Otherwise a new account is created and the external account linked to it.</li>
 * </ol>
 *
 * <p>What the person meant ({@link OAuthIntent}) decides which of those may happen. A <b>login</b> never creates an
 * account: with none to sign into it fails with {@code account_not_found}, and the site sends the person to its
 * sign-up page. A <b>sign-up</b> never signs into an existing account: it fails with {@code account_exists}, and the
 * site sends the person to its login page.
 *
 * A user can have any number of linked accounts next to a password, so linking never replaces another provider.
 */
public class ExternalIdentityResolver {

    private static final Logger log = LoggerFactory.getLogger(ExternalIdentityResolver.class);
    private static final int MAX_NAME_LENGTH = 200;

    /** What a provider told us about the person, already read out of its attributes by the {@code OAuth2AttributeMapper}. */
    public record Profile(String providerId, String email, String name, String avatar, boolean emailVerifiedByIdp) {}

    /** @param created true when this login made a brand-new account (as opposed to signing in or linking) */
    public record Resolution(BaseUser user, boolean created) {}

    private final UserStore userStore;
    private final IdentityStore identityStore;
    private final UserType userType;
    private final PostRegistrationHook postRegistrationHook;
    private final AccountLinkPolicy accountLinkPolicy;
    /** Optional: announces a newly created account (USER_CREATED), which sign-up through a provider otherwise never did. */
    private AuthEventPublisher eventPublisher;
    /** Optional: the same rule the sign-up form applies to an email address (placeholder domains and the like). */
    private EmailAddressPolicy emailPolicy;

    public ExternalIdentityResolver(UserStore userStore, IdentityStore identityStore, UserType userType,
                                    PostRegistrationHook postRegistrationHook, AccountLinkPolicy accountLinkPolicy) {
        this.userStore = userStore;
        this.identityStore = identityStore;
        this.userType = userType;
        this.postRegistrationHook = postRegistrationHook;
        this.accountLinkPolicy = accountLinkPolicy;
    }

    public void setEventPublisher(AuthEventPublisher eventPublisher) {
        this.eventPublisher = eventPublisher;
    }

    public void setEmailPolicy(EmailAddressPolicy emailPolicy) {
        this.emailPolicy = emailPolicy;
    }

    public Resolution resolve(String provider, Profile profile, OAuthIntent intent) {
        Optional<String> linked = identityStore.findUserId(provider, profile.providerId());
        if (linked.isPresent()) {
            BaseUser user = userStore.findById(linked.get()).orElseThrow(() -> {
                log.error("[tsk-auth] {}/{} is linked to user {} who no longer exists", provider, profile.providerId(), linked.get());
                return error("server_error", "This sign-in is linked to an account that no longer exists.");
            });
            if (intent == OAuthIntent.SIGNUP) throw accountExists();
            requireActive(user);
            syncProfile(user, profile.name(), profile.avatar());
            return new Resolution(user, false);
        }

        Resolution resolution = linkOrCreate(provider, profile, intent);
        requireActive(resolution.user());
        return resolution;
    }

    private Resolution linkOrCreate(String provider, Profile p, OAuthIntent intent) {
        if (p.email() != null) {
            Optional<BaseUser> byEmail = userStore.findByEmail(p.email().toLowerCase(Locale.ROOT));
            if (byEmail.isPresent()) {
                // Signing up with an address that already has an account: log in instead (nothing is linked yet).
                if (intent == OAuthIntent.SIGNUP) throw accountExists();
                if (p.emailVerifiedByIdp()) {
                    // A matching email alone is not ownership of the existing account - see AccountLinkPolicy.
                    accountLinkPolicy.requireLinkable(byEmail.get());
                    return new Resolution(linkIdentity(byEmail.get(), provider, p.providerId(), p.name(), p.avatar()), false);
                }
                throw error("account_exists_different_method",
                        "An account already exists for this email using a different sign-in method. "
                                + "Log in with that method instead.");
            }
        }
        if (intent == OAuthIntent.LOGIN) {
            throw error("account_not_found", "There is no account for this " + provider + " sign-in. Sign up first.");
        }
        if (p.email() != null && emailPolicy != null && !emailPolicy.permits(p.email())) {
            throw error("email_not_allowed", "That email address cannot be used to create an account.");
        }
        return createUser(provider, p, 0);
    }

    /**
     * Attaches the external account to an existing user, next to whatever they already have. Only reachable when the
     * provider asserts the email is verified (enforced by {@link AccountLinkPolicy}).
     */
    BaseUser linkIdentity(BaseUser user, String provider, String providerId, String name, String avatar) {
        try {
            identityStore.link(user.getId(), provider, providerId);
        } catch (IdentityStore.IdentityConflictException e) {
            throw error("account_link_conflict", "This " + provider + " account is already linked to a different user.");
        }
        log.info("[tsk-auth] Linked provider={} to existing userId={} (matched by verified email)", provider, user.getId());
        // Attaching a sign-in method to an account is a security-relevant change: it is another way in
        if (eventPublisher != null) {
            try {
                eventPublisher.publish(AuthEventPublisher.AuthEvent.of(AuthEventPublisher.EventType.IDENTITY_LINKED, user.getId(),
                        provider, null, null, true, java.util.Map.of("matchedBy", "verified-email")));
            } catch (RuntimeException e) {
                log.warn("[tsk-auth] IDENTITY_LINKED could not be published: {}", e.getClass().getSimpleName());
            }
        }
        user.setEmailVerified(true);
        if (name != null) user.setName(truncate(name, MAX_NAME_LENGTH));
        if (avatar != null) user.setAvatar(avatar);
        user.setLastLoginAt(Instant.now());
        user.setUpdatedAt(Instant.now());
        return userStore.save(user);
    }

    private Resolution createUser(String provider, Profile p, int attempt) {
        BaseUser user = userType.newUser();
        user.setEmail(p.email() != null ? p.email().toLowerCase(Locale.ROOT) : (provider + "_" + p.providerId() + "@oauth.local"));
        user.setUsername(UsernameGenerator.generate(userStore, p.name(), user.getEmail()));
        user.setName(truncate(p.name(), MAX_NAME_LENGTH));
        user.setAvatar(p.avatar());
        user.setEmailVerified(p.emailVerifiedByIdp() && p.email() != null);
        user.setStatus("ACTIVE");
        user.setLastLoginAt(Instant.now());
        user.setCreatedAt(Instant.now());
        user.setUpdatedAt(Instant.now());
        BaseUser saved;
        try {
            saved = userStore.save(user);
        } catch (RuntimeException e) {
            // Two simultaneous first logins for the same external account can both find it unlinked and both try
            // to save; the loser fails on a unique constraint. The winner has (or is about to have) linked it.
            Optional<BaseUser> raced = identityStore.findUserId(provider, p.providerId()).flatMap(userStore::findById);
            if (raced.isPresent()) return new Resolution(raced.get(), false);
            // Not that race: the generated username most likely collided with a different concurrent sign-up
            // (existsByUsername is only a pre-check, not atomic). Retry once with a fresh username.
            if (attempt == 0) return createUser(provider, p, attempt + 1);
            throw new OAuth2AuthenticationException(new OAuth2Error("server_error"),
                    "Failed to create user for provider=" + provider, e);
        }
        try {
            identityStore.link(saved.getId(), provider, p.providerId());
        } catch (IdentityStore.IdentityConflictException lostRace) {
            // The same external account was linked to another new user between our check and now: use theirs.
            userStore.deleteById(saved.getId());
            return new Resolution(identityStore.findUserId(provider, p.providerId()).flatMap(userStore::findById)
                    .orElseThrow(() -> error("server_error", "Failed to link the new account to " + provider)), false);
        }
        postRegistrationHook.onRegistered(saved);
        announceCreated(saved, provider);
        return new Resolution(saved, true);
    }

    private void requireActive(BaseUser user) {
        if (!user.isActive()) {
            throw error("account_suspended", "Account is suspended. Contact support.");
        }
    }

    private void syncProfile(BaseUser user, String name, String avatar) {
        if (name != null) name = truncate(name, MAX_NAME_LENGTH);
        if (name != null && !name.equals(user.getName())) user.setName(name);
        if (avatar != null && !avatar.equals(user.getAvatar())) user.setAvatar(avatar);
        // Backfill for accounts created before username generation existed on this path.
        if (user.getUsername() == null) {
            user.setUsername(UsernameGenerator.generate(userStore, user.getName(), user.getEmail()));
        }
        user.setLastLoginAt(Instant.now());
        user.setUpdatedAt(Instant.now());
        userStore.save(user);
    }

    private void announceCreated(BaseUser saved, String provider) {
        if (eventPublisher == null) return;
        try {
            eventPublisher.publish(AuthEventPublisher.AuthEvent.of(
                    AuthEventPublisher.EventType.USER_CREATED, saved.getId(), provider, null, null, true));
        } catch (RuntimeException e) {
            log.warn("[tsk-auth] USER_CREATED could not be published for a new {} user: {}", provider, e.getClass().getSimpleName());
        }
    }

    private static OAuth2AuthenticationException accountExists() {
        return error("account_exists", "An account already exists for this sign-in. Log in instead.");
    }

    private static OAuth2AuthenticationException error(String code, String message) {
        return new OAuth2AuthenticationException(new OAuth2Error(code), message);
    }

    private static String truncate(String value, int maxLength) {
        return value != null && value.length() > maxLength ? value.substring(0, maxLength) : value;
    }
}
