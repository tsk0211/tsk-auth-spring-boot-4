package dev.tsk.auth.provider.credential;

import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.AuthStepResult;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.provider.AuthProvider;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * The check a password and a PIN share: the user types a secret, it is compared with the stored hash, and an active
 * account then either finishes the login or goes on to its MFA step. A subclass passes a {@link Secret} that names it and
 * where its hash is kept; extend it for any other typed secret.
 */
public abstract class TskSecretAuthProvider implements AuthProvider {

    /**
     * What sets one typed secret apart from another.
     *
     * @param type           the credential type, such as {@code PASSWORD}
     * @param field          the request field that carries the secret, such as {@code password}
     * @param missingMessage the message when the secret is missing, such as "Password is required"
     * @param present        whether a user has a secret of this kind set
     * @param storedHash     the stored hash of this kind of secret
     */
    public record Secret(String type, String field, String missingMessage,
                         Predicate<UserCredential> present, Function<UserCredential, String> storedHash) {}

    private final Secret secret;
    private final UserStore userStore;
    private final CredentialStore credentialStore;
    private final PasswordEncoder encoder;

    protected TskSecretAuthProvider(Secret secret, UserStore userStore, CredentialStore credentialStore,
                                    PasswordEncoder encoder) {
        this.secret          = java.util.Objects.requireNonNull(secret, "secret");
        this.userStore       = userStore;
        this.credentialStore = credentialStore;
        this.encoder         = java.util.Objects.requireNonNull(encoder, "encoder");
    }

    @Override
    public String type() { return secret.type(); }

    @Override
    public boolean supports(String credentialType) { return type().equals(credentialType); }

    @Override
    public AuthStepResult authenticate(AuthState state, Map<String, String> credentials) {
        String typed = credentials.get(secret.field());
        if (typed == null || typed.isBlank()) {
            return AuthStepResult.failed(secret.missingMessage());
        }

        String userId = state.getUserId();
        if (userId == null || userId.isBlank()) {
            return AuthStepResult.failed("Invalid auth state");
        }

        // Same generic message as a wrong secret below: distinguishing "not configured" from "wrong" here would let a
        // caller probe which credential types an account has, which identify() is careful never to reveal up front.
        Optional<UserCredential> credOpt = credentialStore.findByUserId(userId);
        if (credOpt.isEmpty() || !secret.present().test(credOpt.get())) {
            return AuthStepResult.failed("Invalid credentials");
        }

        if (!encoder.matches(typed, secret.storedHash().apply(credOpt.get()))) {
            return AuthStepResult.failed("Invalid credentials");
        }

        Optional<BaseUser> userOpt = userStore.findById(userId);
        if (userOpt.isEmpty() || !userOpt.get().isActive()) {
            return AuthStepResult.failed("Account is not active");
        }

        if (userOpt.get().isMfaEnabled()) {
            // C-2 fix: pass the user's enrolled MFA type so the orchestrator can route to the correct MfaProvider
            // (TOTP, EMAIL_OTP, SMS_OTP). Fall back to "TOTP" for legacy users with mfaEnabled=true but no mfaType stored.
            String mfaType = userOpt.get().getMfaType() != null ? userOpt.get().getMfaType() : "TOTP";
            return AuthStepResult.mfaRequired(state.getUserId(), state.getId(), mfaType);
        }

        return AuthStepResult.complete(state.getUserId());
    }
}
