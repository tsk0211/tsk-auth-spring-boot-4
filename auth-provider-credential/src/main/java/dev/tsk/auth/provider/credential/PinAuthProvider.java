package dev.tsk.auth.provider.credential;

import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Handles PIN-based authentication.
 * Useful for mobile apps and kiosk-style UIs where a short numeric code
 * is preferred over a full password after initial login.
 */
public class PinAuthProvider extends TskSecretAuthProvider {

    public static final String TYPE_NAME = "PIN";

    private static final Secret SECRET = new Secret(TYPE_NAME, "pin", "PIN is required",
            UserCredential::hasPin, UserCredential::getPinHash);

    /** Checks against BCrypt at cost 12, as before; prefer the constructor that takes the shared encoder. */
    public PinAuthProvider(UserStore userStore, CredentialStore credentialStore) {
        this(userStore, credentialStore, new BCryptPasswordEncoder(12));
    }

    public PinAuthProvider(UserStore userStore, CredentialStore credentialStore, PasswordEncoder encoder) {
        super(SECRET, userStore, credentialStore, encoder);
    }
}
