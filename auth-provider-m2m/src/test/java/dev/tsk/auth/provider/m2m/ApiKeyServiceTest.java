package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.model.ApiKey;
import dev.tsk.auth.core.port.ApiKeyStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Test suite for ApiKeyService.
 *
 * Covers API key creation, validation, revocation, and SHA-256 hashing.
 * Keys are stored as SHA-256 hashes only; raw keys are returned once and never stored.
 */
class ApiKeyServiceTest {

    private ApiKeyStore apiKeyStore;
    private ApiKeyService apiKeyService;

    @BeforeEach
    void setUp() {
        apiKeyStore = mock(ApiKeyStore.class);
        apiKeyService = new ApiKeyService(apiKeyStore);
    }

    // =========================================================================
    // Test: SHA-256 Hashing Consistency and Correctness
    // =========================================================================

    @Test
    @DisplayName("SHA-256 hash is deterministic — same input produces same hash")
    void sha256_isDeterministic() {
        // Arrange & Act
        String input = "test_secret_value";
        String hash1 = ApiKeyService.sha256(input);
        String hash2 = ApiKeyService.sha256(input);

        // Assert
        assertThat(hash1).isEqualTo(hash2);
        assertThat(hash1).isNotEmpty();
        assertThat(hash1).hasSizeGreaterThan(0);
    }

    @Test
    @DisplayName("SHA-256 produces different hashes for different inputs")
    void sha256_differentiatesInputs() {
        // Arrange & Act
        String hash1 = ApiKeyService.sha256("secret_one");
        String hash2 = ApiKeyService.sha256("secret_two");

        // Assert
        assertThat(hash1).isNotEqualTo(hash2);
    }

    @Test
    @DisplayName("SHA-256 produces hexadecimal output")
    void sha256_producesHexOutput() {
        // Arrange & Act
        String hash = ApiKeyService.sha256("test");

        // Assert: SHA-256 produces 64 hex characters
        assertThat(hash).matches("[0-9a-f]{64}");
    }

    // =========================================================================
    // Test: API Key Creation
    // =========================================================================

    @Test
    @DisplayName("create() returns a raw key with tsk_ak_ prefix")
    void create_returnsRawKeyWithPrefix() {
        // Arrange
        String userId = "user-123";
        String name = "My API Key";
        List<String> scopes = List.of("read", "write");
        Duration validity = Duration.ofDays(90);

        ApiKey savedKey = new ApiKey();
        savedKey.setId("key-id-1");
        when(apiKeyStore.create(any(ApiKey.class))).thenReturn(savedKey);

        // Act
        ApiKeyService.CreationResult result = apiKeyService.create(userId, name, scopes, validity);

        // Assert
        assertThat(result.rawKey()).startsWith("tsk_ak_");
        assertThat(result.rawKey()).hasSizeGreaterThan("tsk_ak_".length());
        assertThat(result.record()).isEqualTo(savedKey);
    }

    @Test
    @DisplayName("create() stores only the SHA-256 hash, not the raw key")
    void create_storesHashedKeyNotRaw() {
        // Arrange
        String userId = "user-123";
        String name = "My API Key";
        List<String> scopes = List.of("read", "write");

        ApiKey savedKey = new ApiKey();
        savedKey.setId("key-id-1");
        when(apiKeyStore.create(any(ApiKey.class))).thenReturn(savedKey);

        // Act
        ApiKeyService.CreationResult result = apiKeyService.create(userId, name, scopes, null);

        // Assert
        ArgumentCaptor<ApiKey> keyCaptor = ArgumentCaptor.forClass(ApiKey.class);
        verify(apiKeyStore).create(keyCaptor.capture());

        ApiKey savedApiKey = keyCaptor.getValue();
        String rawKey = result.rawKey();
        String expectedHash = ApiKeyService.sha256(rawKey);

        assertThat(savedApiKey.getHashedKey()).isEqualTo(expectedHash);
        assertThat(savedApiKey.getHashedKey()).isNotEqualTo(rawKey);
    }

    @Test
    @DisplayName("create() sets metadata: userId, name, scopes, createdAt")
    void create_setsMetadata() {
        // Arrange
        String userId = "user-456";
        String name = "Production Key";
        List<String> scopes = List.of("admin");
        Duration validity = Duration.ofDays(365);

        ApiKey savedKey = new ApiKey();
        savedKey.setId("key-id-2");
        when(apiKeyStore.create(any(ApiKey.class))).thenReturn(savedKey);

        Instant beforeCreate = Instant.now();

        // Act
        ApiKeyService.CreationResult result = apiKeyService.create(userId, name, scopes, validity);

        Instant afterCreate = Instant.now();

        // Assert
        ArgumentCaptor<ApiKey> keyCaptor = ArgumentCaptor.forClass(ApiKey.class);
        verify(apiKeyStore).create(keyCaptor.capture());

        ApiKey savedApiKey = keyCaptor.getValue();
        assertThat(savedApiKey.getUserId()).isEqualTo(userId);
        assertThat(savedApiKey.getName()).isEqualTo(name);
        assertThat(savedApiKey.getScopes()).isEqualTo(scopes);
        assertThat(savedApiKey.getCreatedAt()).isBetween(beforeCreate, afterCreate);
        assertThat(savedApiKey.isRevoked()).isFalse();
    }

    @Test
    @DisplayName("create() sets expiresAt correctly when validity is provided")
    void create_setsExpiryWhenValidityProvided() {
        // Arrange
        String userId = "user-789";
        Duration validity = Duration.ofDays(30);

        ApiKey savedKey = new ApiKey();
        savedKey.setId("key-id-3");
        when(apiKeyStore.create(any(ApiKey.class))).thenReturn(savedKey);

        Instant beforeCreate = Instant.now();

        // Act
        ApiKeyService.CreationResult result = apiKeyService.create(userId, "Temp Key", null, validity);

        Instant afterCreate = Instant.now();

        // Assert
        ArgumentCaptor<ApiKey> keyCaptor = ArgumentCaptor.forClass(ApiKey.class);
        verify(apiKeyStore).create(keyCaptor.capture());

        ApiKey savedApiKey = keyCaptor.getValue();
        assertThat(savedApiKey.getExpiresAt()).isNotNull();
        assertThat(savedApiKey.getExpiresAt()).isBetween(
                beforeCreate.plus(validity),
                afterCreate.plus(validity)
        );
    }

    @Test
    @DisplayName("create() sets expiresAt to null when validity is null (never expires)")
    void create_noExpiryWhenValidityNull() {
        // Arrange
        String userId = "user-999";

        ApiKey savedKey = new ApiKey();
        savedKey.setId("key-id-4");
        when(apiKeyStore.create(any(ApiKey.class))).thenReturn(savedKey);

        // Act
        ApiKeyService.CreationResult result = apiKeyService.create(userId, "Forever Key", List.of("read"), null);

        // Assert
        ArgumentCaptor<ApiKey> keyCaptor = ArgumentCaptor.forClass(ApiKey.class);
        verify(apiKeyStore).create(keyCaptor.capture());

        ApiKey savedApiKey = keyCaptor.getValue();
        assertThat(savedApiKey.getExpiresAt()).isNull();
    }

    // =========================================================================
    // Test: API Key Validation
    // =========================================================================

    @Test
    @DisplayName("validate() accepts a valid raw key and returns the ApiKey")
    void validate_acceptsValidKey() {
        // Arrange
        String rawKey = "tsk_ak_ABCDEFGHIJKLMNOPQRSTUVWXYZabcde";
        String hashedKey = ApiKeyService.sha256(rawKey);

        ApiKey storedKey = new ApiKey();
        storedKey.setId("key-id-1");
        storedKey.setUserId("user-123");
        storedKey.setHashedKey(hashedKey);
        storedKey.setRevoked(false);
        storedKey.setExpiresAt(null);
        storedKey.setLastUsedAt(null);

        when(apiKeyStore.findByHashedKey(hashedKey)).thenReturn(Optional.of(storedKey));

        // Act
        Optional<ApiKey> result = apiKeyService.validate(rawKey);

        // Assert
        assertThat(result).isPresent();
        assertThat(result.get().getId()).isEqualTo("key-id-1");
        assertThat(result.get().getUserId()).isEqualTo("user-123");
    }

    @Test
    @DisplayName("validate() rejects null key")
    void validate_rejectsNullKey() {
        // Act
        Optional<ApiKey> result = apiKeyService.validate(null);

        // Assert
        assertThat(result).isEmpty();
        verify(apiKeyStore, never()).findByHashedKey(any());
    }

    @Test
    @DisplayName("validate() rejects key without tsk_ak_ prefix")
    void validate_rejectsMissingPrefix() {
        // Act
        Optional<ApiKey> result = apiKeyService.validate("some_invalid_key");

        // Assert
        assertThat(result).isEmpty();
        verify(apiKeyStore, never()).findByHashedKey(any());
    }

    @Test
    @DisplayName("validate() rejects revoked key")
    void validate_rejectsRevokedKey() {
        // Arrange
        String rawKey = "tsk_ak_ABCDEFGHIJKLMNOPQRSTUVWXYZabcde";
        String hashedKey = ApiKeyService.sha256(rawKey);

        ApiKey revokedKey = new ApiKey();
        revokedKey.setId("key-id-2");
        revokedKey.setHashedKey(hashedKey);
        revokedKey.setRevoked(true);  // REVOKED
        revokedKey.setExpiresAt(null);

        when(apiKeyStore.findByHashedKey(hashedKey)).thenReturn(Optional.of(revokedKey));

        // Act
        Optional<ApiKey> result = apiKeyService.validate(rawKey);

        // Assert
        assertThat(result).isEmpty();
    }

    @Test
    @DisplayName("validate() rejects expired key")
    void validate_rejectsExpiredKey() {
        // Arrange
        String rawKey = "tsk_ak_ABCDEFGHIJKLMNOPQRSTUVWXYZabcde";
        String hashedKey = ApiKeyService.sha256(rawKey);

        ApiKey expiredKey = new ApiKey();
        expiredKey.setId("key-id-3");
        expiredKey.setHashedKey(hashedKey);
        expiredKey.setRevoked(false);
        expiredKey.setExpiresAt(Instant.now().minusSeconds(60));  // EXPIRED

        when(apiKeyStore.findByHashedKey(hashedKey)).thenReturn(Optional.of(expiredKey));

        // Act
        Optional<ApiKey> result = apiKeyService.validate(rawKey);

        // Assert
        assertThat(result).isEmpty();
    }

    @Test
    @DisplayName("validate() updates lastUsedAt on successful validation")
    void validate_updatesLastUsedAt() {
        // Arrange
        String rawKey = "tsk_ak_ABCDEFGHIJKLMNOPQRSTUVWXYZabcde";
        String hashedKey = ApiKeyService.sha256(rawKey);

        ApiKey storedKey = new ApiKey();
        storedKey.setId("key-id-4");
        storedKey.setHashedKey(hashedKey);
        storedKey.setRevoked(false);
        storedKey.setExpiresAt(null);
        storedKey.setLastUsedAt(null);

        when(apiKeyStore.findByHashedKey(hashedKey)).thenReturn(Optional.of(storedKey));

        Instant beforeValidate = Instant.now();

        // Act
        Optional<ApiKey> result = apiKeyService.validate(rawKey);

        Instant afterValidate = Instant.now();

        // Assert
        assertThat(result).isPresent();
        ApiKey returnedKey = result.get();
        assertThat(returnedKey.getLastUsedAt()).isBetween(beforeValidate, afterValidate);

        // Verify the store was called to update lastUsedAt
        ArgumentCaptor<String> keyIdCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Instant> timestampCaptor = ArgumentCaptor.forClass(Instant.class);
        verify(apiKeyStore).touchLastUsedAt(keyIdCaptor.capture(), timestampCaptor.capture());
        assertThat(keyIdCaptor.getValue()).isEqualTo("key-id-4");
    }

    @Test
    @DisplayName("validate() does not perform full object save, only touchLastUsedAt")
    void validate_onlyTouchesLastUsedAtNotFullSave() {
        // Arrange
        String rawKey = "tsk_ak_ABCDEFGHIJKLMNOPQRSTUVWXYZabcde";
        String hashedKey = ApiKeyService.sha256(rawKey);

        ApiKey storedKey = new ApiKey();
        storedKey.setId("key-id-5");
        storedKey.setHashedKey(hashedKey);
        storedKey.setRevoked(false);
        storedKey.setExpiresAt(null);

        when(apiKeyStore.findByHashedKey(hashedKey)).thenReturn(Optional.of(storedKey));

        // Act
        apiKeyService.validate(rawKey);

        // Assert: save() should NOT be called (BUG-10 fix)
        verify(apiKeyStore, never()).save(any());
        // Only touchLastUsedAt should be called
        verify(apiKeyStore).touchLastUsedAt(any(), any());
    }

    // =========================================================================
    // Test: Key Revocation
    // =========================================================================

    @Test
    @DisplayName("revoke() marks the key as revoked when requestingUserId matches owner")
    void revoke_successfullyRevokesOwnedKey() {
        // Arrange
        String keyId = "key-id-6";
        String userId = "user-123";

        ApiKey keyToRevoke = new ApiKey();
        keyToRevoke.setId(keyId);
        keyToRevoke.setUserId(userId);
        keyToRevoke.setRevoked(false);

        when(apiKeyStore.findById(keyId)).thenReturn(Optional.of(keyToRevoke));

        // Act
        apiKeyService.revoke(keyId, userId);

        // Assert
        ArgumentCaptor<ApiKey> keyCaptor = ArgumentCaptor.forClass(ApiKey.class);
        verify(apiKeyStore).save(keyCaptor.capture());
        assertThat(keyCaptor.getValue().isRevoked()).isTrue();
    }

    @Test
    @DisplayName("revoke() throws SecurityException when requestingUserId doesn't match key owner")
    void revoke_throwsExceptionForUnauthorized() {
        // Arrange
        String keyId = "key-id-7";
        String keyOwner = "user-123";
        String requestingUser = "user-456";

        ApiKey keyToRevoke = new ApiKey();
        keyToRevoke.setId(keyId);
        keyToRevoke.setUserId(keyOwner);

        when(apiKeyStore.findById(keyId)).thenReturn(Optional.of(keyToRevoke));

        // Act & Assert
        assertThatThrownBy(() -> apiKeyService.revoke(keyId, requestingUser))
                .isInstanceOf(SecurityException.class)
                .hasMessageContaining("Cannot revoke a key that belongs to another user");

        // Verify save was NOT called
        verify(apiKeyStore, never()).save(any());
    }

    @Test
    @DisplayName("revoke() silently succeeds for non-existent key")
    void revoke_silentlySucceedsForNonExistentKey() {
        // Arrange
        String keyId = "key-nonexistent";
        when(apiKeyStore.findById(keyId)).thenReturn(Optional.empty());

        // Act & Assert: should not throw
        apiKeyService.revoke(keyId, "user-123");

        // Verify save was NOT called
        verify(apiKeyStore, never()).save(any());
    }

    // =========================================================================
    // Test: List Keys for User
    // =========================================================================

    @Test
    @DisplayName("listForUser() returns all keys for a user")
    void listForUser_returnsUserKeys() {
        // Arrange
        String userId = "user-999";
        List<ApiKey> userKeys = List.of(
                new ApiKey() {{ setId("key-1"); setUserId(userId); }},
                new ApiKey() {{ setId("key-2"); setUserId(userId); }}
        );

        when(apiKeyStore.findByUserId(userId)).thenReturn(userKeys);

        // Act
        List<ApiKey> result = apiKeyService.listForUser(userId);

        // Assert
        assertThat(result).hasSize(2);
        assertThat(result).allSatisfy(key -> assertThat(key.getUserId()).isEqualTo(userId));
    }

    // =========================================================================
    // Test: Constants and Prefix
    // =========================================================================

    @Test
    @DisplayName("Generated key has exactly 32 random characters after tsk_ak_ prefix")
    void generatedKey_hasCorrectLength() {
        // Arrange & Act
        ApiKey savedKey = new ApiKey();
        savedKey.setId("key-id-test");
        when(apiKeyStore.create(any(ApiKey.class))).thenReturn(savedKey);

        ApiKeyService.CreationResult result = apiKeyService.create("user-test", "test", null, null);

        // Assert
        String rawKey = result.rawKey();
        String prefix = "tsk_ak_";
        assertThat(rawKey).startsWith(prefix);

        // Total length should be prefix + 32 random chars
        int randomPartLength = rawKey.length() - prefix.length();
        assertThat(randomPartLength).isEqualTo(32);
    }

    @Test
    @DisplayName("displayPrefix is set to first 16 characters of the raw key")
    void displayPrefix_isFirst16CharsOfRawKey() {
        // Arrange
        ApiKey savedKey = new ApiKey();
        savedKey.setId("key-id-prefix");
        when(apiKeyStore.create(any(ApiKey.class))).thenReturn(savedKey);

        // Act
        ApiKeyService.CreationResult result = apiKeyService.create("user-123", "test", null, null);

        // Assert
        ArgumentCaptor<ApiKey> keyCaptor = ArgumentCaptor.forClass(ApiKey.class);
        verify(apiKeyStore).create(keyCaptor.capture());

        ApiKey savedApiKey = keyCaptor.getValue();
        String rawKey = result.rawKey();
        String expectedDisplayPrefix = rawKey.substring(0, Math.min(rawKey.length(), 16));

        assertThat(savedApiKey.getDisplayPrefix()).isEqualTo(expectedDisplayPrefix);
    }
}
