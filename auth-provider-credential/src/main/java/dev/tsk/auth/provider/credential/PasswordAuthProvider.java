package dev.tsk.auth.provider.credential;

import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Handles Email + Password and Username + Password authentication.
 * The identify step (finding the user) is done by the AuthOrchestrator before
 * this provider is called — state.getUserId() is guaranteed non-null here.
 */
public class PasswordAuthProvider extends TskSecretAuthProvider {

    public static final String TYPE_NAME = "PASSWORD";

    private static final Secret SECRET = new Secret(TYPE_NAME, "password", "Password is required",
            UserCredential::hasPassword, UserCredential::getPasswordHash);

    /**
     * Checks against BCrypt at cost 12 (about 300ms per hash: strong against brute force, fine for interactive login),
     * as before; prefer the constructor that takes the shared encoder.
     */
    public PasswordAuthProvider(UserStore userStore, CredentialStore credentialStore) {
        this(userStore, credentialStore, new BCryptPasswordEncoder(12));
    }

    public PasswordAuthProvider(UserStore userStore, CredentialStore credentialStore, PasswordEncoder encoder) {
        super(SECRET, userStore, credentialStore, encoder);
    }
}
