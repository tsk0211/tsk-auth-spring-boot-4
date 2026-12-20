package dev.tsk.auth.core.provider;

import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.AuthStepResult;

import java.util.Map;

/**
 * Strategy interface for every primary authentication method.
 *
 * One implementation per auth type. Spring collects all of them automatically.
 * The AuthOrchestrator routes to the correct provider by type().
 *
 * Built-in types: PASSWORD | PIN | MAGIC_LINK | EMAIL_OTP | SMS_OTP | GOOGLE |
 *                 GITHUB | FACEBOOK | COGNITO | OIDC | API_KEY | CLIENT_CREDENTIALS
 */
public interface AuthProvider {

    /** Unique identifier for this provider. Matches AuthState.primaryType. */
    String type();

    /**
     * Whether this provider can handle the given credential type.
     * Also used to determine if the provider should be offered to a specific user
     * (e.g. SMS_OTP returns false if user.phoneNumber is null).
     */
    boolean supports(String credentialType);

    /**
     * Perform the authentication step.
     *
     * @param state   current auth flow state (identifies user, tracks step)
     * @param credentials  provider-specific inputs (password, OTP code, token, etc.)
     * @return result indicating COMPLETE, MFA_REQUIRED, PENDING, or FAILED
     */
    AuthStepResult authenticate(AuthState state, Map<String, String> credentials);
}
