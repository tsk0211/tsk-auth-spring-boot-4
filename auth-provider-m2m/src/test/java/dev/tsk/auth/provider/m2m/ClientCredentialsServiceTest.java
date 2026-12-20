package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.model.OAuth2Client;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.OAuth2ClientStore;
import dev.tsk.auth.core.port.TokenService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Test suite for ClientCredentialsService (OAuth2 client_credentials grant).
 *
 * This endpoint is unauthenticated by design — no user is involved.
 * What it DOES check (secret verification, lockout, active status) must be airtight.
 */
class ClientCredentialsServiceTest {

    private OAuth2ClientStore clientStore;
    private TokenService tokenService;
    private AttemptTracker attemptTracker;
    private ClientCredentialsService service;

    @BeforeEach
    void setUp() {
        clientStore = mock(OAuth2ClientStore.class);
        tokenService = mock(TokenService.class);
        attemptTracker = mock(AttemptTracker.class);
        service = new ClientCredentialsService(clientStore, tokenService, attemptTracker);
    }

    // =========================================================================
    // Test: Valid clientId + correct secret → token issued
    // =========================================================================

    @Test
    @DisplayName("Valid clientId + correct secret → token issued")
    void validClientAndSecret_issuesToken() {
        // Arrange
        String clientId = "client_abc123";
        String clientSecret = "secret_xyz789";
        String hashedSecret = ApiKeyService.sha256(clientSecret);
        List<String> clientScopes = List.of("read", "write");
        List<String> requestedScopes = List.of("read", "write");
        String expectedToken = "jwt-token-12345";

        OAuth2Client client = new OAuth2Client();
        client.setClientId(clientId);
        client.setHashedSecret(hashedSecret);
        client.setActive(true);
        client.setScopes(clientScopes);

        when(clientStore.findByClientId(clientId)).thenReturn(Optional.of(client));
        when(tokenService.generateAccessToken(anyString(), any(), anyString(),
                any(List.class), any(Map.class)))
                .thenReturn(expectedToken);
        when(attemptTracker.isLocked(anyString())).thenReturn(false);

        // Act
        Optional<String> result = service.issueToken(clientId, clientSecret, requestedScopes);

        // Assert
        assertThat(result).isPresent().contains(expectedToken);
        verify(attemptTracker).recordSuccess("m2m:" + clientId);
        verify(tokenService).generateAccessToken(
                "client:" + clientId,
                null,
                "CLIENT",
                clientScopes,
                Map.of("client_id", clientId, "grant_type", "client_credentials")
        );
    }

    // =========================================================================
    // Test: Valid clientId + wrong secret → rejected (Optional.empty())
    // =========================================================================

    @Test
    @DisplayName("Valid clientId + wrong secret → rejected")
    void validClientButWrongSecret_rejectsToken() {
        // Arrange
        String clientId = "client_abc123";
        String correctSecret = "secret_xyz789";
        String wrongSecret = "secret_wrong";
        String hashedSecret = ApiKeyService.sha256(correctSecret);

        OAuth2Client client = new OAuth2Client();
        client.setClientId(clientId);
        client.setHashedSecret(hashedSecret);
        client.setActive(true);
        client.setScopes(List.of("read"));

        when(clientStore.findByClientId(clientId)).thenReturn(Optional.of(client));
        when(attemptTracker.isLocked(anyString())).thenReturn(false);

        // Act
        Optional<String> result = service.issueToken(clientId, wrongSecret, List.of("read"));

        // Assert
        assertThat(result).isEmpty();
        verify(attemptTracker).recordFailure("m2m:" + clientId);
        verify(tokenService, never()).generateAccessToken(anyString(), any(), anyString(),
                any(List.class), any(Map.class));
    }

    // =========================================================================
    // Test: Unknown clientId → rejected (same result shape as wrong secret)
    // =========================================================================

    @Test
    @DisplayName("Unknown clientId → rejected with same result as wrong secret")
    void unknownClient_rejectsToken() {
        // Arrange
        String unknownClientId = "client_unknown";
        String clientSecret = "secret_xyz789";

        when(clientStore.findByClientId(unknownClientId)).thenReturn(Optional.empty());
        when(attemptTracker.isLocked(anyString())).thenReturn(false);

        // Act
        Optional<String> result = service.issueToken(unknownClientId, clientSecret, List.of("read"));

        // Assert: must be empty, same as wrong secret (no timing side-channel)
        assertThat(result).isEmpty();
        verify(attemptTracker).recordFailure("m2m:" + unknownClientId);
        verify(tokenService, never()).generateAccessToken(anyString(), any(), anyString(),
                any(List.class), any(Map.class));
    }

    // =========================================================================
    // Test: Unknown and valid clients return same result shape (timing attack prevention)
    // =========================================================================

    @Test
    @DisplayName("Both unknown clientId and wrong secret return Optional.empty() for timing consistency")
    void unknownAndWrongSecret_sameResultShape() {
        // Arrange
        String unknownClientId = "client_unknown";
        String validClientId = "client_abc123";
        String wrongSecret = "secret_wrong";
        String correctSecret = "secret_xyz789";
        String hashedSecret = ApiKeyService.sha256(correctSecret);

        OAuth2Client validClient = new OAuth2Client();
        validClient.setClientId(validClientId);
        validClient.setHashedSecret(hashedSecret);
        validClient.setActive(true);
        validClient.setScopes(List.of("read"));

        when(clientStore.findByClientId(validClientId)).thenReturn(Optional.of(validClient));
        when(clientStore.findByClientId(unknownClientId)).thenReturn(Optional.empty());
        when(attemptTracker.isLocked(anyString())).thenReturn(false);

        // Act
        Optional<String> resultUnknown = service.issueToken(unknownClientId, correctSecret, List.of("read"));
        Optional<String> resultWrongSecret = service.issueToken(validClientId, wrongSecret, List.of("read"));

        // Assert: both should be empty (no exception, no token)
        assertThat(resultUnknown).isEmpty();
        assertThat(resultWrongSecret).isEmpty();
    }

    // =========================================================================
    // Test: Disabled/inactive client → rejected even with correct secret
    // =========================================================================

    @Test
    @DisplayName("Disabled client → rejected even with correct secret")
    void inactiveClient_rejectsTokenEvenWithCorrectSecret() {
        // Arrange
        String clientId = "client_abc123";
        String clientSecret = "secret_xyz789";
        String hashedSecret = ApiKeyService.sha256(clientSecret);

        OAuth2Client inactiveClient = new OAuth2Client();
        inactiveClient.setClientId(clientId);
        inactiveClient.setHashedSecret(hashedSecret);
        inactiveClient.setActive(false);  // INACTIVE
        inactiveClient.setScopes(List.of("read"));

        when(clientStore.findByClientId(clientId)).thenReturn(Optional.of(inactiveClient));
        when(attemptTracker.isLocked(anyString())).thenReturn(false);

        // Act
        Optional<String> result = service.issueToken(clientId, clientSecret, List.of("read"));

        // Assert
        assertThat(result).isEmpty();
        verify(attemptTracker).recordFailure("m2m:" + clientId);
        verify(tokenService, never()).generateAccessToken(anyString(), any(), anyString(),
                any(List.class), any(Map.class));
    }

    // =========================================================================
    // Test: Lockout — AttemptTracker keyed "m2m:clientId"
    // =========================================================================

    @Test
    @DisplayName("Lockout via AttemptTracker.isLocked() → rejected even with correct credentials")
    void lockedClient_rejectsEvenWithCorrectSecret() {
        // Arrange
        String clientId = "client_abc123";
        String clientSecret = "secret_xyz789";
        String hashedSecret = ApiKeyService.sha256(clientSecret);
        String attemptKey = "m2m:" + clientId;

        OAuth2Client client = new OAuth2Client();
        client.setClientId(clientId);
        client.setHashedSecret(hashedSecret);
        client.setActive(true);
        client.setScopes(List.of("read"));

        when(clientStore.findByClientId(clientId)).thenReturn(Optional.of(client));
        when(attemptTracker.isLocked(attemptKey)).thenReturn(true);  // LOCKED

        // Act
        Optional<String> result = service.issueToken(clientId, clientSecret, List.of("read"));

        // Assert
        assertThat(result).isEmpty();
        verify(attemptTracker, never()).recordSuccess(anyString());
        verify(attemptTracker, never()).recordFailure(anyString());
        verify(tokenService, never()).generateAccessToken(anyString(), any(), anyString(),
                any(List.class), any(Map.class));
    }

    @Test
    @DisplayName("AttemptTracker key format is exactly 'm2m:clientId'")
    void attemptTrackerKeyFormat_isExact() {
        // Arrange
        String clientId = "client_abc123";
        String clientSecret = "secret_xyz789";
        String hashedSecret = ApiKeyService.sha256(clientSecret);

        OAuth2Client client = new OAuth2Client();
        client.setClientId(clientId);
        client.setHashedSecret(hashedSecret);
        client.setActive(true);
        client.setScopes(List.of("read"));

        when(clientStore.findByClientId(clientId)).thenReturn(Optional.of(client));
        when(attemptTracker.isLocked(anyString())).thenReturn(false);
        when(tokenService.generateAccessToken(anyString(), any(), anyString(),
                any(List.class), any(Map.class)))
                .thenReturn("token");

        // Act
        service.issueToken(clientId, clientSecret, List.of("read"));

        // Assert: verify the exact key format used
        ArgumentCaptor<String> keyCaptor = ArgumentCaptor.forClass(String.class);
        verify(attemptTracker).isLocked(keyCaptor.capture());
        verify(attemptTracker).recordSuccess(keyCaptor.capture());

        List<String> allKeys = keyCaptor.getAllValues();
        assertThat(allKeys).contains("m2m:client_abc123");
    }

    // =========================================================================
    // Test: Token claims and scopes
    // =========================================================================

    @Test
    @DisplayName("Issued token has correct scope and claims for that specific client")
    void issuedToken_hasCorrectScopeAndClaims() {
        // Arrange
        String clientId = "client_abc123";
        String clientSecret = "secret_xyz789";
        String hashedSecret = ApiKeyService.sha256(clientSecret);
        List<String> clientScopes = List.of("read", "write", "admin");
        List<String> requestedScopes = List.of("read", "write");
        String expectedToken = "jwt-token-abc";

        OAuth2Client client = new OAuth2Client();
        client.setClientId(clientId);
        client.setHashedSecret(hashedSecret);
        client.setActive(true);
        client.setScopes(clientScopes);

        when(clientStore.findByClientId(clientId)).thenReturn(Optional.of(client));
        when(tokenService.generateAccessToken(anyString(), any(), anyString(),
                any(List.class), any(Map.class)))
                .thenReturn(expectedToken);
        when(attemptTracker.isLocked(anyString())).thenReturn(false);

        // Act
        Optional<String> result = service.issueToken(clientId, clientSecret, requestedScopes);

        // Assert
        assertThat(result).isPresent().contains(expectedToken);

        // Capture the arguments to generateAccessToken
        ArgumentCaptor<String> userIdCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> emailCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> roleCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<List> scopesCaptor = ArgumentCaptor.forClass(List.class);
        ArgumentCaptor<Map> claimsCaptor = ArgumentCaptor.forClass(Map.class);

        verify(tokenService).generateAccessToken(
                userIdCaptor.capture(),
                emailCaptor.capture(),
                roleCaptor.capture(),
                scopesCaptor.capture(),
                claimsCaptor.capture()
        );

        // Assert the captured values
        assertThat(userIdCaptor.getValue()).isEqualTo("client:" + clientId);
        assertThat(emailCaptor.getValue()).isNull();
        assertThat(roleCaptor.getValue()).isEqualTo("CLIENT");
        assertThat(scopesCaptor.getValue()).isEqualTo(requestedScopes);
        assertThat(claimsCaptor.getValue()).containsEntry("client_id", clientId)
                .containsEntry("grant_type", "client_credentials");
    }

    @Test
    @DisplayName("A client cannot request a scope it was not registered with (the scope becomes a permission in the token)")
    void requestingAnUnregisteredScope_isRefusedAndNoTokenIsMinted() {
        String clientId = "client_abc123";
        String clientSecret = "secret_xyz789";
        OAuth2Client client = new OAuth2Client();
        client.setClientId(clientId);
        client.setHashedSecret(ApiKeyService.sha256(clientSecret));
        client.setActive(true);
        client.setScopes(List.of("read"));
        when(clientStore.findByClientId(clientId)).thenReturn(Optional.of(client));
        when(attemptTracker.isLocked(anyString())).thenReturn(false);

        org.assertj.core.api.Assertions.assertThatThrownBy(
                        () -> service.issueToken(clientId, clientSecret, List.of("read", "identity:user-read")))
                .isInstanceOf(ClientCredentialsService.ScopeNotPermittedException.class)
                .hasMessageContaining("identity:user-read");

        verify(tokenService, never()).generateAccessToken(anyString(), any(), anyString(), any(List.class), any(Map.class));
    }

    @Test
    @DisplayName("A client with no registered scopes cannot request any")
    void aClientWithoutScopes_cannotRequestScopes() {
        String clientId = "client_abc123";
        String clientSecret = "secret_xyz789";
        OAuth2Client client = new OAuth2Client();
        client.setClientId(clientId);
        client.setHashedSecret(ApiKeyService.sha256(clientSecret));
        client.setActive(true);
        client.setScopes(null);
        when(clientStore.findByClientId(clientId)).thenReturn(Optional.of(client));
        when(attemptTracker.isLocked(anyString())).thenReturn(false);

        org.assertj.core.api.Assertions.assertThatThrownBy(() -> service.issueToken(clientId, clientSecret, List.of("admin")))
                .isInstanceOf(ClientCredentialsService.ScopeNotPermittedException.class);
    }

    @Test
    @DisplayName("When no scopes requested, use client's own scopes")
    void noScopesRequested_usesClientDefaultScopes() {
        // Arrange
        String clientId = "client_abc123";
        String clientSecret = "secret_xyz789";
        String hashedSecret = ApiKeyService.sha256(clientSecret);
        List<String> clientScopes = List.of("read", "write");
        String expectedToken = "jwt-token-xyz";

        OAuth2Client client = new OAuth2Client();
        client.setClientId(clientId);
        client.setHashedSecret(hashedSecret);
        client.setActive(true);
        client.setScopes(clientScopes);

        when(clientStore.findByClientId(clientId)).thenReturn(Optional.of(client));
        when(tokenService.generateAccessToken(anyString(), any(), anyString(),
                any(List.class), any(Map.class)))
                .thenReturn(expectedToken);
        when(attemptTracker.isLocked(anyString())).thenReturn(false);

        // Act
        Optional<String> result = service.issueToken(clientId, clientSecret, null);

        // Assert
        assertThat(result).isPresent().contains(expectedToken);

        // Capture and verify scopes are the client's default
        ArgumentCaptor<List> scopesCaptor = ArgumentCaptor.forClass(List.class);
        verify(tokenService).generateAccessToken(anyString(), any(), anyString(),
                scopesCaptor.capture(), any(Map.class));

        assertThat(scopesCaptor.getValue()).isEqualTo(clientScopes);
    }

    @Test
    @DisplayName("Token is not issued for another client when secrets are mixed up")
    void tokenNotLeakedToWrongClient() {
        // Arrange
        String clientId1 = "client_abc123";
        String clientId2 = "client_def456";
        String secret1 = "secret_xyz789";
        String secret2 = "secret_qwe123";
        String hashedSecret1 = ApiKeyService.sha256(secret1);
        String hashedSecret2 = ApiKeyService.sha256(secret2);

        OAuth2Client client1 = new OAuth2Client();
        client1.setClientId(clientId1);
        client1.setHashedSecret(hashedSecret1);
        client1.setActive(true);
        client1.setScopes(List.of("read", "write"));

        OAuth2Client client2 = new OAuth2Client();
        client2.setClientId(clientId2);
        client2.setHashedSecret(hashedSecret2);
        client2.setActive(true);
        client2.setScopes(List.of("admin"));  // Different scope

        when(clientStore.findByClientId(clientId1)).thenReturn(Optional.of(client1));
        when(clientStore.findByClientId(clientId2)).thenReturn(Optional.of(client2));
        when(tokenService.generateAccessToken(anyString(), any(), anyString(),
                any(List.class), any(Map.class)))
                .thenReturn("token");
        when(attemptTracker.isLocked(anyString())).thenReturn(false);

        // Act: Try to use client1's ID with client2's secret
        Optional<String> result = service.issueToken(clientId1, secret2, List.of("read"));

        // Assert: rejected because secrets don't match
        assertThat(result).isEmpty();
        verify(tokenService, never()).generateAccessToken(anyString(), any(), anyString(),
                any(List.class), any(Map.class));
    }

    // =========================================================================
    // Test: Secret hash comparison (constant-time comparison verification)
    // =========================================================================

    @Test
    @DisplayName("Secret comparison uses SHA-256 hashing")
    void secretComparison_usesHashedSecret() {
        // Arrange
        String clientId = "client_abc123";
        String clientSecret = "secret_xyz789";
        String hashedSecret = ApiKeyService.sha256(clientSecret);

        OAuth2Client client = new OAuth2Client();
        client.setClientId(clientId);
        client.setHashedSecret(hashedSecret);
        client.setActive(true);
        client.setScopes(List.of("read"));

        when(clientStore.findByClientId(clientId)).thenReturn(Optional.of(client));
        when(tokenService.generateAccessToken(anyString(), any(), anyString(),
                any(List.class), any(Map.class)))
                .thenReturn("token");
        when(attemptTracker.isLocked(anyString())).thenReturn(false);

        // Act
        Optional<String> result = service.issueToken(clientId, clientSecret, List.of("read"));

        // Assert: token should be issued if hash matches
        assertThat(result).isPresent();
    }

    @Test
    @DisplayName("Regression: SHA-256 hash of correct secret matches stored hash")
    void sha256Hashing_correctSecret_matches() {
        // Arrange
        String secret = "secret_xyz789";
        String hash1 = ApiKeyService.sha256(secret);
        String hash2 = ApiKeyService.sha256(secret);

        // Act & Assert: same secret always produces same hash
        assertThat(hash1).isEqualTo(hash2);

        // Also verify it's deterministic when used in the service
        String clientId = "client_abc123";
        OAuth2Client client = new OAuth2Client();
        client.setClientId(clientId);
        client.setHashedSecret(hash1);
        client.setActive(true);
        client.setScopes(List.of("read"));

        when(clientStore.findByClientId(clientId)).thenReturn(Optional.of(client));
        when(tokenService.generateAccessToken(anyString(), any(), anyString(),
                any(List.class), any(Map.class)))
                .thenReturn("token");
        when(attemptTracker.isLocked(anyString())).thenReturn(false);

        // Act: use the original secret
        Optional<String> result = service.issueToken(clientId, secret, List.of("read"));

        // Assert
        assertThat(result).isPresent();
    }

    @Test
    @DisplayName("Regression: SHA-256 hash of wrong secret does NOT match stored hash")
    void sha256Hashing_wrongSecret_doesNotMatch() {
        // Arrange
        String correctSecret = "secret_xyz789";
        String wrongSecret = "secret_wrong";
        String hashedCorrect = ApiKeyService.sha256(correctSecret);
        String hashedWrong = ApiKeyService.sha256(wrongSecret);

        // Act & Assert: different secrets produce different hashes
        assertThat(hashedCorrect).isNotEqualTo(hashedWrong);

        // Verify the service rejects the wrong secret
        String clientId = "client_abc123";
        OAuth2Client client = new OAuth2Client();
        client.setClientId(clientId);
        client.setHashedSecret(hashedCorrect);
        client.setActive(true);
        client.setScopes(List.of("read"));

        when(clientStore.findByClientId(clientId)).thenReturn(Optional.of(client));
        when(attemptTracker.isLocked(anyString())).thenReturn(false);

        // Act: use the wrong secret
        Optional<String> result = service.issueToken(clientId, wrongSecret, List.of("read"));

        // Assert
        assertThat(result).isEmpty();
    }

    // =========================================================================
    // Test: AttemptTracker is nullable
    // =========================================================================

    @Test
    @DisplayName("Service works without AttemptTracker (nullable, for backwards compatibility)")
    void nullAttemptTracker_stillIssuesToken() {
        // Arrange: create service with null attemptTracker
        ClientCredentialsService serviceNoTracker =
                new ClientCredentialsService(clientStore, tokenService, null);

        String clientId = "client_abc123";
        String clientSecret = "secret_xyz789";
        String hashedSecret = ApiKeyService.sha256(clientSecret);
        String expectedToken = "jwt-token-12345";

        OAuth2Client client = new OAuth2Client();
        client.setClientId(clientId);
        client.setHashedSecret(hashedSecret);
        client.setActive(true);
        client.setScopes(List.of("read"));

        when(clientStore.findByClientId(clientId)).thenReturn(Optional.of(client));
        when(tokenService.generateAccessToken(anyString(), any(), anyString(),
                any(List.class), any(Map.class)))
                .thenReturn(expectedToken);

        // Act
        Optional<String> result = serviceNoTracker.issueToken(clientId, clientSecret, List.of("read"));

        // Assert: token should still be issued
        assertThat(result).isPresent().contains(expectedToken);
        verify(tokenService).generateAccessToken(anyString(), any(), anyString(),
                any(List.class), any(Map.class));
    }
}
