package dev.tsk.auth.provider.oauth2;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.IdentityStore;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;

/**
 * When may a verified OAuth2/OIDC login be attached to an <em>existing</em> local account that
 * merely has the same email address?
 *
 * <p>A matching email is not proof of ownership of that account. Credential sign-up does not
 * verify the address, so anyone can register {@code victim@example.com} with a password of their
 * choosing before the victim ever shows up. If the victim's later "Sign in with Google" were then
 * linked onto that row, the attacker's password would still be on it — permanent access to the
 * victim's account (pre-account hijacking). So linking requires that the account's ownership of
 * the address is already established, i.e. one of:
 *
 * <ul>
 *   <li>the account's email is <b>verified</b> ({@code emailVerified}) — proven earlier by an
 *       identity provider or by completing a mailed password reset; or</li>
 *   <li>the account is <b>unclaimed</b> — no credential of any kind and never signed in through a
 *       provider (a row created for an operator, such as the configured admin address). Nobody can
 *       be logged into it, so there is nothing for an attacker to have planted, and the provider's
 *       verified email is the first proof of ownership it has had.</li>
 * </ul>
 *
 * An unverified account that <em>has</em> a credential is never linked. Its real owner can recover
 * it through the password-reset flow, which proves control of the mailbox and marks the address
 * verified — after which linking works.
 */
public class AccountLinkPolicy {

    public static final String ERROR_CODE = "account_link_unverified";

    private final CredentialStore credentials;
    private final IdentityStore identities;

    /**
     * @param credentials may be {@code null} when no credential store exists; unclaimed rows then cannot be proven unclaimed
     * @param identities  where a user's linked external accounts are looked up
     */
    public AccountLinkPolicy(CredentialStore credentials, IdentityStore identities) {
        this.credentials = credentials;
        this.identities = identities;
    }

    public boolean mayLink(BaseUser existing) {
        if (existing.isEmailVerified()) return true;
        return isUnclaimed(existing);
    }

    /** @throws OAuth2AuthenticationException {@value #ERROR_CODE} when linking is not permitted */
    public void requireLinkable(BaseUser existing) {
        if (!mayLink(existing)) {
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(ERROR_CODE),
                    "An account already exists for this email address, but its ownership has not been "
                            + "verified, so this sign-in method cannot be attached to it. Sign in with your "
                            + "password, or use \"Forgot password\" to confirm you own the address.");
        }
    }

    private boolean isUnclaimed(BaseUser user) {
        if (credentials == null || user.getId() == null) return false;
        boolean neverSignedInViaProvider = identities.findByUserId(user.getId()).isEmpty();
        return neverSignedInViaProvider && credentials.findByUserId(user.getId()).isEmpty();
    }
}
