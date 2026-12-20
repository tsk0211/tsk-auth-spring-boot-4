package dev.tsk.auth.core.account;

import dev.tsk.auth.core.model.LinkedIdentity;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.IdentityStore;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Which ways a user can sign in: {@code "password"} when they have a password, then each linked external provider
 * (one entry per provider) in the order they were linked. A user who signed up with a password and later added Google
 * has both; neither replaced the other.
 *
 * <p>"Password" is read from the credential, never stored as an identity row, so it cannot drift from the truth.
 */
public class SignInMethods {

    private final CredentialStore credentials;
    private final IdentityStore identities;

    /** Either may be {@code null} (a deployment without that store); that source then contributes nothing. */
    public SignInMethods(CredentialStore credentials, IdentityStore identities) {
        this.credentials = credentials;
        this.identities = identities;
    }

    public List<String> of(String userId) {
        Set<String> methods = new LinkedHashSet<>();
        if (credentials != null) {
            UserCredential credential = credentials.findByUserId(userId).orElse(null);
            if (credential != null && credential.hasPassword()) methods.add(LinkedIdentity.PASSWORD);
        }
        if (identities != null) {
            for (LinkedIdentity identity : identities.findByUserId(userId)) methods.add(identity.provider());
        }
        return new ArrayList<>(methods);
    }
}
