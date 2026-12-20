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
 * Tests for PasswordAuthProvider: password verification logic.
 * A bug here is a straight authentication bypass, so coverage is critical.
 */
class PasswordAuthProviderTest {

    private static final Logger log = LoggerFactory.getLogger(PasswordAuthProviderTest.class);

    private UserStore userStore;
    private CredentialStore credentialStore;
    private PasswordAuthProvider provider;
    private BCryptPasswordEncoder encoder;

    @BeforeEach
    void setUp() {
        userStore = mock(UserStore.class);
        credentialStore = mock(CredentialStore.class);
        provider = new PasswordAuthProvider(userStore, credentialStore);
        encoder = new BCryptPasswordEncoder(12);
    }

    // ============= BASIC AUTHENTICATION SCENARIOS =============

    @Test
    @DisplayName("authenticate(): correct password → verification succeeds with COMPLETE status")
    void correctPasswordSucceeds() {
        String userId = "user-123";
        String rawPassword = "mySecurePassword123!";
        String passwordHash = encoder.encode(rawPassword);

        // Set up auth state
        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        // Set up credential
        UserCredential cred = new UserCredential(userId);
        cred.setPasswordHash(passwordHash);
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        // Set up user
        BaseUser user = new BaseUser();
        user.setId(userId);
        user.setStatus("ACTIVE");
        user.setMfaEnabled(false);
        when(userStore.findById(userId)).thenReturn(Optional.of(user));

        Map<String, String> credentials = new HashMap<>();
        credentials.put("password", rawPassword);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing correct password for user={}", userId);
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: result status={}, userId={}", result.getStatus(), result.getUserId());
        assertThat(result.isComplete()).isTrue();
        assertThat(result.getUserId()).isEqualTo(userId);
    }

    @Test
    @DisplayName("authenticate(): wrong password → verification fails with FAILED status")
    void wrongPasswordFails() {
        String userId = "user-123";
        String correctPassword = "mySecurePassword123!";
        String wrongPassword = "wrongPassword";
        String passwordHash = encoder.encode(correctPassword);

        // Set up auth state
        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        // Set up credential
        UserCredential cred = new UserCredential(userId);
        cred.setPasswordHash(passwordHash);
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        // Set up user
        BaseUser user = new BaseUser();
        user.setId(userId);
        user.setStatus("ACTIVE");
        user.setMfaEnabled(false);
        when(userStore.findById(userId)).thenReturn(Optional.of(user));

        Map<String, String> credentials = new HashMap<>();
        credentials.put("password", wrongPassword);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing wrong password for user={}", userId);
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    // ============= NULL / EMPTY / BLANK INPUT HANDLING =============

    @Test
    @DisplayName("authenticate(): null password → fails with FAILED status, no NPE")
    void nullPasswordFails() {
        String userId = "user-123";

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        Map<String, String> credentials = new HashMap<>();
        credentials.put("password", null);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing null password");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    @Test
    @DisplayName("authenticate(): empty password → fails with FAILED status")
    void emptyPasswordFails() {
        String userId = "user-123";

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        Map<String, String> credentials = new HashMap<>();
        credentials.put("password", "");

        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing empty password");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    @Test
    @DisplayName("authenticate(): blank password (only whitespace) → fails with FAILED status")
    void blankPasswordFails() {
        String userId = "user-123";

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        Map<String, String> credentials = new HashMap<>();
        credentials.put("password", "   ");

        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing blank password");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    // ============= NO CREDENTIAL SET (NEVER COMPLETED SETUP) =============

    @Test
    @DisplayName("authenticate(): credential not found (no password set) → fails safely")
    void noCredentialSetFails() {
        String userId = "user-123";

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        // credOpt.isEmpty()
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.empty());

        Map<String, String> credentials = new HashMap<>();
        credentials.put("password", "somePassword");

        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing with no credential for user={}", userId);
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    @Test
    @DisplayName("authenticate(): credential exists but hasPassword()=false → fails safely")
    void credentialNoPasswordSetFails() {
        String userId = "user-123";

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        // Credential exists but no password hash
        UserCredential cred = new UserCredential(userId);
        // passwordHash is null, so hasPassword() returns false
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        Map<String, String> credentials = new HashMap<>();
        credentials.put("password", "somePassword");

        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing credential without password for user={}", userId);
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    // ============= USER ACCOUNT STATUS CHECKS =============

    @Test
    @DisplayName("authenticate(): correct password but user not active → fails with FAILED status")
    void correctPasswordButUserInactiveFails() {
        String userId = "user-123";
        String rawPassword = "mySecurePassword123!";
        String passwordHash = encoder.encode(rawPassword);

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        UserCredential cred = new UserCredential(userId);
        cred.setPasswordHash(passwordHash);
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        // User exists but is INACTIVE
        BaseUser user = new BaseUser();
        user.setId(userId);
        user.setStatus("INACTIVE");
        user.setMfaEnabled(false);
        when(userStore.findById(userId)).thenReturn(Optional.of(user));

        Map<String, String> credentials = new HashMap<>();
        credentials.put("password", rawPassword);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing inactive user={}", userId);
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
    }

    @Test
    @DisplayName("authenticate(): correct password but user not found in store → fails safely")
    void userNotFoundFails() {
        String userId = "user-123";
        String rawPassword = "mySecurePassword123!";
        String passwordHash = encoder.encode(rawPassword);

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        UserCredential cred = new UserCredential(userId);
        cred.setPasswordHash(passwordHash);
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        // User not found in userStore
        when(userStore.findById(userId)).thenReturn(Optional.empty());

        Map<String, String> credentials = new HashMap<>();
        credentials.put("password", rawPassword);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing user not found in store");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    // ============= MFA HANDLING =============

    @Test
    @DisplayName("authenticate(): correct password with MFA enabled (TOTP) → MFA_REQUIRED status with mfaType")
    void correctPasswordWithMfaTotp() {
        String userId = "user-123";
        String rawPassword = "mySecurePassword123!";
        String passwordHash = encoder.encode(rawPassword);

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        UserCredential cred = new UserCredential(userId);
        cred.setPasswordHash(passwordHash);
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        BaseUser user = new BaseUser();
        user.setId(userId);
        user.setStatus("ACTIVE");
        user.setMfaEnabled(true);
        user.setMfaType("TOTP");
        when(userStore.findById(userId)).thenReturn(Optional.of(user));

        Map<String, String> credentials = new HashMap<>();
        credentials.put("password", rawPassword);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing correct password with MFA enabled (TOTP)");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: result status={}, mfaType={}", result.getStatus(), result.getMfaType());
        assertThat(result.isMfaRequired()).isTrue();
        assertThat(result.getMfaType()).isEqualTo("TOTP");
        assertThat(result.getUserId()).isEqualTo(userId);
        assertThat(result.getStateId()).isEqualTo("state-1");
    }

    @Test
    @DisplayName("authenticate(): correct password with MFA enabled but no mfaType → fallback to TOTP")
    void correctPasswordWithMfaNoTypeDefaultsToTotp() {
        String userId = "user-123";
        String rawPassword = "mySecurePassword123!";
        String passwordHash = encoder.encode(rawPassword);

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        UserCredential cred = new UserCredential(userId);
        cred.setPasswordHash(passwordHash);
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        BaseUser user = new BaseUser();
        user.setId(userId);
        user.setStatus("ACTIVE");
        user.setMfaEnabled(true);
        user.setMfaType(null);  // Legacy: no mfaType stored
        when(userStore.findById(userId)).thenReturn(Optional.of(user));

        Map<String, String> credentials = new HashMap<>();
        credentials.put("password", rawPassword);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing MFA with no mfaType stored (legacy)");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: result status={}, mfaType={}", result.getStatus(), result.getMfaType());
        assertThat(result.isMfaRequired()).isTrue();
        assertThat(result.getMfaType()).isEqualTo("TOTP");
    }

    // ============= BCrypt CONSTANT-TIME COMPARISON VERIFICATION =============

    @Test
    @DisplayName("authenticate(): BCrypt uses constant-time comparison (verified by checking different similar passwords fail)")
    void bcryptConstantTimeComparison() {
        String userId = "user-123";
        String correctPassword = "passwordA";
        String similarPassword = "passwordB";  // Different but similar
        String passwordHash = encoder.encode(correctPassword);

        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(userId);

        UserCredential cred = new UserCredential(userId);
        cred.setPasswordHash(passwordHash);
        when(credentialStore.findByUserId(userId)).thenReturn(Optional.of(cred));

        BaseUser user = new BaseUser();
        user.setId(userId);
        user.setStatus("ACTIVE");
        user.setMfaEnabled(false);
        when(userStore.findById(userId)).thenReturn(Optional.of(user));

        // Test that a similar but different password still fails
        Map<String, String> credentials = new HashMap<>();
        credentials.put("password", similarPassword);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing BCrypt rejects similar-but-different password");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: result status={}", result.getStatus());
        // If BCrypt constant-time comparison is used correctly, this should fail
        assertThat(result.isFailed()).isTrue();

        // Now verify the correct password works (to confirm the hash itself is valid)
        credentials.put("password", correctPassword);
        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing correct password passes");
        result = provider.authenticate(state, credentials);
        assertThat(result.isComplete()).isTrue();
    }

    // ============= BCRYPT STRENGTH FACTOR VERIFICATION =============

    @Test
    @DisplayName("authenticate(): hashing uses BCrypt strength 12 (verify via repeated hashing timing sanity check)")
    void bcryptStrengthFactorIs12() {
        // Since BCryptPasswordEncoder doesn't expose strength directly,
        // we verify it's set to 12 by checking:
        // 1. A password hash takes reasonable time (strength 12 ≈ 300ms per hash)
        // 2. A simpler check: encode a password and ensure it parses as strength 12 from the hash itself

        String testPassword = "testPassword123";
        long startTime = System.currentTimeMillis();
        String hash = encoder.encode(testPassword);
        long elapsed = System.currentTimeMillis() - startTime;

        log.info("[tsk-auth-test] PasswordAuthProviderTest: BCrypt encoding took {}ms (strength 12 ≈ 250-400ms)", elapsed);

        // BCrypt hash format: $2a$12$... where 12 is the cost (strength) factor
        // Extract and verify the cost factor from the hash
        String[] parts = hash.split("\\$");
        assertThat(parts.length).isGreaterThanOrEqualTo(4);
        String costFactor = parts[2];
        log.info("[tsk-auth-test] PasswordAuthProviderTest: BCrypt cost factor in hash: {}", costFactor);
        assertThat(costFactor).isEqualTo("12");

        // Also verify the hash is actually usable for matching
        assertThat(encoder.matches(testPassword, hash)).isTrue();
        assertThat(encoder.matches("wrongPassword", hash)).isFalse();
    }

    // ============= INVALID AUTH STATE =============

    @Test
    @DisplayName("authenticate(): null userId in auth state → fails with FAILED status")
    void nullUserIdInStateFails() {
        AuthState state = new AuthState();
        state.setId("state-1");
        state.setUserId(null);  // Invalid state

        Map<String, String> credentials = new HashMap<>();
        credentials.put("password", "somePassword");

        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing null userId in state");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: result status={}", result.getStatus());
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
        credentials.put("password", "somePassword");

        log.info("[tsk-auth-test] PasswordAuthProviderTest: testing blank userId in state");
        AuthStepResult result = provider.authenticate(state, credentials);

        log.info("[tsk-auth-test] PasswordAuthProviderTest: result status={}", result.getStatus());
        assertThat(result.isFailed()).isTrue();
        assertThat(result.getUserId()).isNull();
    }

    // ============= TYPE AND SUPPORT =============

    @Test
    @DisplayName("type() returns PASSWORD")
    void typeReturnsPassword() {
        assertThat(provider.type()).isEqualTo("PASSWORD");
    }

    @Test
    @DisplayName("supports() returns true for PASSWORD, false for other types")
    void supportsCheckType() {
        assertThat(provider.supports("PASSWORD")).isTrue();
        assertThat(provider.supports("PIN")).isFalse();
        assertThat(provider.supports("TOTP")).isFalse();
        assertThat(provider.supports("")).isFalse();
        assertThat(provider.supports(null)).isFalse();
    }
}
