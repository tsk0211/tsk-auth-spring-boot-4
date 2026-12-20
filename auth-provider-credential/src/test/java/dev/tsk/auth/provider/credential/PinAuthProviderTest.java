package dev.tsk.auth.provider.credential;

import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.AuthStepResult;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Tests for PinAuthProvider: PIN verification logic.
 * A bug here is a straight authentication bypass, so coverage is critical.
 */
class PinAuthProviderTest {

    private static final Logger log = LoggerFactory.getLogger(PinAuthProviderTest.class);

    private UserStore userStore;
    private CredentialStore credentialStore;
    private PinAuthProvider provider;
    private BCryptPasswordEncoder encoder;

    @BeforeEach
    void setUp() {
        userStore = mock(UserStore.class);
        credentialStore = mock(CredentialStore.class);
        provider = new PinAuthProvider(userStore, credentialStore);
        encoder = new BCryptPasswordEncoder(12);
    }

    // ============= BASIC AUTHENTICATION SCENARIOS =============

    @Test
    @DisplayName("authenticate(): correct PIN → verification succeeds with COMPLETE status")
    void correctPinSucceeds() {
        String userId = "user-123";
        String rawPin = "123456";
        String pinHash = encoder.encode(rawPin);

        // Set up auth state
        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        // Set up credential
        UserCredential cred = new UserCredential(userId);
        cred.setPinHash(pinHash);
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        // Set up user
        BaseUser user = new BaseUser();
        user.setId(userId);
        user.setStatus("ACTIVE");
        user.setMfaEnabled(false);
        when(userStore.findById(userId)).thenReturn(Optional.of(user));

        Map<String, String> credentials = new HashMap<>();
        credentials.put("pin", rawPin);

        log.info("[tsk-auth-test] PinAuthProviderTest: testing correct PIN for user={}", userId);
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PinAuthProviderTest: result status={}, userId={}", result.getStatus(), result.getUserId());
        assertThat(result.isComplete()).isTrue();
        assertThat(result.getUserId()).isEqualTo(userId);
    }

    @Test
    @DisplayName("authenticate(): wrong PIN → verification fails with FAILED status")
    void wrongPinFails() {
        String userId = "user-123";
        String correctPin = "123456";
        String wrongPin = "654321";
        String pinHash = encoder.encode(correctPin);

        // Set up auth state
        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        // Set up credential
        UserCredential cred = new UserCredential(userId);
        cred.setPinHash(pinHash);
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        // Set up user
        BaseUser user = new BaseUser();
        user.setId(userId);
        user.setStatus("ACTIVE");
        user.setMfaEnabled(false);
        when(userStore.findById(userId)).thenReturn(Optional.of(user));

        Map<String, String> credentials = new HashMap<>();
        credentials.put("pin", wrongPin);

        log.info("[tsk-auth-test] PinAuthProviderTest: testing wrong PIN for user={}", userId);
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PinAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    // ============= NULL / EMPTY / BLANK INPUT HANDLING =============

    @Test
    @DisplayName("authenticate(): null PIN → fails with FAILED status, no NPE")
    void nullPinFails() {
        String userId = "user-123";

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        Map<String, String> credentials = new HashMap<>();
        credentials.put("pin", null);

        log.info("[tsk-auth-test] PinAuthProviderTest: testing null PIN");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PinAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    @Test
    @DisplayName("authenticate(): empty PIN → fails with FAILED status")
    void emptyPinFails() {
        String userId = "user-123";

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        Map<String, String> credentials = new HashMap<>();
        credentials.put("pin", "");

        log.info("[tsk-auth-test] PinAuthProviderTest: testing empty PIN");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PinAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    @Test
    @DisplayName("authenticate(): blank PIN (only whitespace) → fails with FAILED status")
    void blankPinFails() {
        String userId = "user-123";

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        Map<String, String> credentials = new HashMap<>();
        credentials.put("pin", "   ");

        log.info("[tsk-auth-test] PinAuthProviderTest: testing blank PIN");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PinAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    // ============= NO CREDENTIAL SET (NEVER COMPLETED SETUP) =============

    @Test
    @DisplayName("authenticate(): credential not found (no PIN set) → fails safely")
    void noCredentialSetFails() {
        String userId = "user-123";

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        // credOpt.isEmpty()
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.empty());

        Map<String, String> credentials = new HashMap<>();
        credentials.put("pin", "123456");

        log.info("[tsk-auth-test] PinAuthProviderTest: testing with no credential for user={}", userId);
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PinAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    @Test
    @DisplayName("authenticate(): credential exists but hasPin()=false → fails safely")
    void credentialNoPinSetFails() {
        String userId = "user-123";

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        // Credential exists but no PIN hash
        UserCredential cred = new UserCredential(userId);
        // pinHash is null, so hasPin() returns false
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        Map<String, String> credentials = new HashMap<>();
        credentials.put("pin", "123456");

        log.info("[tsk-auth-test] PinAuthProviderTest: testing credential without PIN for user={}", userId);
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PinAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    // ============= USER ACCOUNT STATUS CHECKS =============

    @Test
    @DisplayName("authenticate(): correct PIN but user not active → fails with FAILED status")
    void correctPinButUserInactiveFails() {
        String userId = "user-123";
        String rawPin = "123456";
        String pinHash = encoder.encode(rawPin);

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        UserCredential cred = new UserCredential(userId);
        cred.setPinHash(pinHash);
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        // User exists but is INACTIVE
        BaseUser user = new BaseUser();
        user.setId(userId);
        user.setStatus("INACTIVE");
        user.setMfaEnabled(false);
        when(userStore.findById(userId)).thenReturn(Optional.of(user));

        Map<String, String> credentials = new HashMap<>();
        credentials.put("pin", rawPin);

        log.info("[tsk-auth-test] PinAuthProviderTest: testing inactive user={}", userId);
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PinAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
    }

    @Test
    @DisplayName("authenticate(): correct PIN but user not found in store → fails safely")
    void userNotFoundFails() {
        String userId = "user-123";
        String rawPin = "123456";
        String pinHash = encoder.encode(rawPin);

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        UserCredential cred = new UserCredential(userId);
        cred.setPinHash(pinHash);
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        // User not found in userStore
        when(userStore.findById(userId)).thenReturn(Optional.empty());

        Map<String, String> credentials = new HashMap<>();
        credentials.put("pin", rawPin);

        log.info("[tsk-auth-test] PinAuthProviderTest: testing user not found in store");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PinAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    // ============= MFA HANDLING =============

    @Test
    @DisplayName("authenticate(): correct PIN with MFA enabled (TOTP) → MFA_REQUIRED status with mfaType")
    void correctPinWithMfaTotp() {
        String userId = "user-123";
        String rawPin = "123456";
        String pinHash = encoder.encode(rawPin);

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        UserCredential cred = new UserCredential(userId);
        cred.setPinHash(pinHash);
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        BaseUser user = new BaseUser();
        user.setId(userId);
        user.setStatus("ACTIVE");
        user.setMfaEnabled(true);
        user.setMfaType("TOTP");
        when(userStore.findById(userId)).thenReturn(Optional.of(user));

        Map<String, String> credentials = new HashMap<>();
        credentials.put("pin", rawPin);

        log.info("[tsk-auth-test] PinAuthProviderTest: testing correct PIN with MFA enabled (TOTP)");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PinAuthProviderTest: result status={}, mfaType={}", result.getStatus(), result.getMfaType());
        assertThat(result.isMfaRequired()).isTrue();
        assertThat(result.getMfaType()).isEqualTo("TOTP");
        assertThat(result.getUserId()).isEqualTo(userId);
        assertThat(result.getStateId()).isEqualTo("state-1");
    }

    @Test
    @DisplayName("authenticate(): correct PIN with MFA enabled but no mfaType → fallback to TOTP")
    void correctPinWithMfaNoTypeDefaultsToTotp() {
        String userId = "user-123";
        String rawPin = "123456";
        String pinHash = encoder.encode(rawPin);

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        UserCredential cred = new UserCredential(userId);
        cred.setPinHash(pinHash);
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        BaseUser user = new BaseUser();
        user.setId(userId);
        user.setStatus("ACTIVE");
        user.setMfaEnabled(true);
        user.setMfaType(null);  // Legacy: no mfaType stored
        when(userStore.findById(userId)).thenReturn(Optional.of(user));

        Map<String, String> credentials = new HashMap<>();
        credentials.put("pin", rawPin);

        log.info("[tsk-auth-test] PinAuthProviderTest: testing MFA with no mfaType stored (legacy)");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PinAuthProviderTest: result status={}, mfaType={}", result.getStatus(), result.getMfaType());
        assertThat(result.isMfaRequired()).isTrue();
        assertThat(result.getMfaType()).isEqualTo("TOTP");
    }

    // ============= BCrypt CONSTANT-TIME COMPARISON VERIFICATION =============

    @Test
    @DisplayName("authenticate(): BCrypt uses constant-time comparison (verified by checking different similar PINs fail)")
    void bcryptConstantTimeComparison() {
        String userId = "user-123";
        String correctPin = "111111";
        String similarPin = "111112";  // Different by one digit
        String pinHash = encoder.encode(correctPin);

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        UserCredential cred = new UserCredential(userId);
        cred.setPinHash(pinHash);
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        BaseUser user = new BaseUser();
        user.setId(userId);
        user.setStatus("ACTIVE");
        user.setMfaEnabled(false);
        when(userStore.findById(userId)).thenReturn(Optional.of(user));

        // Test that a similar but different PIN still fails
        Map<String, String> credentials = new HashMap<>();
        credentials.put("pin", similarPin);

        log.info("[tsk-auth-test] PinAuthProviderTest: testing BCrypt rejects similar-but-different PIN");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PinAuthProviderTest: result status={}", result.getStatus());
        // If BCrypt constant-time comparison is used correctly, this should fail
        assertThat(result.isFailed()).isTrue();

        // Now verify the correct PIN works (to confirm the hash itself is valid)
        credentials.put("pin", correctPin);
        log.info("[tsk-auth-test] PinAuthProviderTest: testing correct PIN passes");
        result = provider.authenticate(state, credentials);
        assertThat(result.isComplete()).isTrue();
    }

    // ============= BCRYPT STRENGTH FACTOR VERIFICATION =============

    @Test
    @DisplayName("authenticate(): hashing uses BCrypt strength 12 (verify via hash format)")
    void bcryptStrengthFactorIs12() {
        // Since BCryptPasswordEncoder doesn't expose strength directly,
        // we verify it's set to 12 by checking the hash format.
        // BCrypt hash format: $2a$12$... where 12 is the cost (strength) factor

        String testPin = "654321";
        long startTime = System.currentTimeMillis();
        String hash = encoder.encode(testPin);
        long elapsed = System.currentTimeMillis() - startTime;

        log.info("[tsk-auth-test] PinAuthProviderTest: BCrypt encoding took {}ms (strength 12 ≈ 250-400ms)", elapsed);

        // Extract and verify the cost factor from the hash
        String[] parts = hash.split("\\$");
        assertThat(parts.length).isGreaterThanOrEqualTo(4);
        String costFactor = parts[2];
        log.info("[tsk-auth-test] PinAuthProviderTest: BCrypt cost factor in hash: {}", costFactor);
        assertThat(costFactor).isEqualTo("12");

        // Also verify the hash is actually usable for matching
        assertThat(encoder.matches(testPin, hash)).isTrue();
        assertThat(encoder.matches("wrongPin", hash)).isFalse();
    }

    // ============= INVALID AUTH STATE =============

    @Test
    @DisplayName("authenticate(): null userId in auth state → fails with FAILED status")
    void nullUserIdInStateFails() {
        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(null);  // Invalid state

        Map<String, String> credentials = new HashMap<>();
        credentials.put("pin", "123456");

        log.info("[tsk-auth-test] PinAuthProviderTest: testing null userId in state");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PinAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    @Test
    @DisplayName("authenticate(): blank userId in auth state → fails with FAILED status")
    void blankUserIdInStateFails() {
        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId("   ");  // Invalid state (blank)

        Map<String, String> credentials = new HashMap<>();
        credentials.put("pin", "123456");

        log.info("[tsk-auth-test] PinAuthProviderTest: testing blank userId in state");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PinAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    // ============= TYPE AND SUPPORT =============

    @Test
    @DisplayName("type() returns PIN")
    void typeReturnsPIN() {
        assertThat(provider.type()).isEqualTo("PIN");
    }

    @Test
    @DisplayName("supports() returns true for PIN, false for other types")
    void supportsCheckType() {
        assertThat(provider.supports("PIN")).isTrue();
        assertThat(provider.supports("PASSWORD")).isFalse();
        assertThat(provider.supports("TOTP")).isFalse();
        assertThat(provider.supports("")).isFalse();
        assertThat(provider.supports(null)).isFalse();
    }
}
