package dev.tsk.auth.gateway;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for JwksRemoteKeyProvider: the remote key trust boundary that downstream services
 * rely on to decide which signing keys to trust for JWTs.
 *
 * Covers JWKS fetch, parsing, caching, key rotation, and error handling.
 * A bug here compromises every service behind the gateway.
 */
@ExtendWith(MockitoExtension.class)
class JwksRemoteKeyProviderTest {

    private static final Logger log = LoggerFactory.getLogger(JwksRemoteKeyProviderTest.class);
    private static final String JWKS_URL = "http://auth-service/.well-known/jwks.json";

    private static final String VALID_JWKS_RESPONSE = """
        {
          "keys": [
            {
              "kty": "RSA",
              "kid": "rsa-key-1",
              "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
              "e": "AQAB"
            },
            {
              "kty": "RSA",
              "kid": "rsa-key-2",
              "n": "xjlCRBqkQRRwvKmV9BpGVXP0bL5L3VNDrLKm3zVPyVzU9a8bvV4g4o2TxKLqO5gR9VK3VpAkB2DvL5nQtL5VzVzU9a8bvV4g4o2TxKLqO5gR9VK3VpAkB2DvL5nQtL5VzU9a8bvV4g4o2TxKLqO5gR9VK3VpAkB2DvL5nQtL5VzU9a8bvV4g4o2TxKLqO5gR9VK3VpAkB2DvL5nQtL5VzU",
              "e": "AQAB"
            }
          ]
        }
        """;

    private static final String JWKS_WITH_NEW_KEY = """
        {
          "keys": [
            {
              "kty": "RSA",
              "kid": "rsa-key-2",
              "n": "xjlCRBqkQRRwvKmV9BpGVXP0bL5L3VNDrLKm3zVPyVzU9a8bvV4g4o2TxKLqO5gR9VK3VpAkB2DvL5nQtL5VzVzU9a8bvV4g4o2TxKLqO5gR9VK3VpAkB2DvL5nQtL5VzU9a8bvV4g4o2TxKLqO5gR9VK3VpAkB2DvL5nQtL5VzU9a8bvV4g4o2TxKLqO5gR9VK3VpAkB2DvL5nQtL5VzU",
              "e": "AQAB"
            },
            {
              "kty": "RSA",
              "kid": "rsa-key-3-new",
              "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
              "e": "AQAB"
            }
          ]
        }
        """;

    private static final String MALFORMED_JWKS = "{\"keys\": \"not-an-array\"}";

    private static final String JWKS_WITHOUT_KEYS_ARRAY = "{\"data\": []}";

    private static final String JWKS_WITH_NON_RSA_KEY = """
        {
          "keys": [
            {
              "kty": "EC",
              "kid": "ec-key-1",
              "crv": "P-256",
              "x": "WKn-ZIGevcwGIyyrzFoZNBdaq9_TsqzGl96oc0CWuis",
              "y": "y77t-RvAHRKTsSGdIYUfweuOvwrvDD-Q3Hv5J0fSKbE"
            }
          ]
        }
        """;

    private static final String JWKS_WITH_MISSING_FIELDS = """
        {
          "keys": [
            {
              "kty": "RSA",
              "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
              "e": "AQAB"
            }
          ]
        }
        """;

    @Mock
    private HttpClient mockHttpClient;

    private JwksRemoteKeyProvider createProvider(long cacheTtlSeconds) throws Exception {
        // The mock goes in through the constructor with eager loading off. Building the provider against the real URL
        // first (and swapping the client afterwards) made every test wait out the full startup-retry backoff, a minute
        // each, trying to resolve a host that does not exist.
        var provider = new JwksRemoteKeyProvider(JWKS_URL, cacheTtlSeconds, mockHttpClient, false, Duration.ZERO);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: created provider with mocked HttpClient");
        return provider;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Valid JWKS response with matching kid
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("publicKeyFor(kid) returns an RSA key when JWKS response contains a matching kid")
    void validJwksResponseWithMatchingKid() throws Exception {
        HttpResponse<String> mockResponse = mockHttpResponse(200, VALID_JWKS_RESPONSE);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(mockResponse);

        JwksRemoteKeyProvider provider = createProvider(3600);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: calling publicKeyFor('rsa-key-1')");
        PublicKey key = provider.publicKeyFor("rsa-key-1");

        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: -> key resolved successfully, algorithm={}", key.getAlgorithm());
        assertThat(key).isNotNull();
        assertThat(key.getAlgorithm()).isEqualTo("RSA");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // JWKS response with no matching kid
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("publicKeyFor(kid) throws IllegalArgumentException when kid is not in JWKS")
    void jwksResponseWithoutMatchingKid() throws Exception {
        HttpResponse<String> mockResponse = mockHttpResponse(200, VALID_JWKS_RESPONSE);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(mockResponse);

        JwksRemoteKeyProvider provider = createProvider(3600);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: calling publicKeyFor('unknown-kid')");
        assertThatThrownBy(() -> provider.publicKeyFor("unknown-kid"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Unknown kid");
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: -> correctly threw IllegalArgumentException");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Malformed/unparseable JWKS response
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("Malformed JWKS response fails gracefully, keeping stale cache (fail-closed for new requests)")
    void malformedJwksResponseFailsGracefully() throws Exception {
        // First: load valid keys
        HttpResponse<String> validResponse = mockHttpResponse(200, VALID_JWKS_RESPONSE);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(validResponse);

        JwksRemoteKeyProvider provider = createProvider(3600);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: loading valid JWKS initially");
        PublicKey initialKey = provider.publicKeyFor("rsa-key-1");
        assertThat(initialKey).isNotNull();

        // Now: return malformed JWKS
        HttpResponse<String> malformedResponse = mockHttpResponse(200, MALFORMED_JWKS);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(malformedResponse);

        // Expire cache and try refresh
        var expiresField = JwksRemoteKeyProvider.class.getDeclaredField("cacheExpiresAt");
        expiresField.setAccessible(true);
        expiresField.set(provider, Instant.EPOCH);

        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: cache expired, attempting refresh with malformed JWKS");
        // The provider should keep the stale cache
        PublicKey staleCachedKey = provider.publicKeyFor("rsa-key-1");
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: -> stale cache still available, key resolved: {}",
                staleCachedKey.getAlgorithm());
        assertThat(staleCachedKey).isNotNull();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // JWKS endpoint unreachable/times out
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("JWKS endpoint unreachable or timeout fails closed (keeps stale cache)")
    void jwksEndpointUnreachableFailsClosed() throws Exception {
        // First: load valid keys
        HttpResponse<String> validResponse = mockHttpResponse(200, VALID_JWKS_RESPONSE);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(validResponse);

        JwksRemoteKeyProvider provider = createProvider(3600);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: loading valid JWKS initially");
        PublicKey initialKey = provider.publicKeyFor("rsa-key-1");
        assertThat(initialKey).isNotNull();

        // Now: simulate connection timeout
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenThrow(new java.net.ConnectException("Connection timeout"));

        // Expire cache and try refresh
        var expiresField = JwksRemoteKeyProvider.class.getDeclaredField("cacheExpiresAt");
        expiresField.setAccessible(true);
        expiresField.set(provider, Instant.EPOCH);

        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: cache expired, HTTP client throws ConnectException");
        // The provider should keep the stale cache instead of failing
        PublicKey staleCachedKey = provider.publicKeyFor("rsa-key-1");
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: -> stale cache still available, key resolved: {}",
                staleCachedKey.getAlgorithm());
        assertThat(staleCachedKey).isNotNull();
    }

    @Test
    @DisplayName("An interrupted JWKS fetch keeps the stale cache and restores the interrupt flag")
    void interruptedFetchKeepsStaleCacheAndInterruptFlag() throws Exception {
        HttpResponse<String> validResponse = mockHttpResponse(200, VALID_JWKS_RESPONSE);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(validResponse);
        JwksRemoteKeyProvider provider = createProvider(3600);
        assertThat(provider.publicKeyFor("rsa-key-1")).isNotNull();

        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenThrow(new InterruptedException("stop"));
        var expiresField = JwksRemoteKeyProvider.class.getDeclaredField("cacheExpiresAt");
        expiresField.setAccessible(true);
        expiresField.set(provider, Instant.EPOCH);

        try {
            assertThat(provider.publicKeyFor("rsa-key-1")).isNotNull();
            assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    @DisplayName("JWKS endpoint returns HTTP error status (non-200) fails closed")
    void jwksEndpointHttpErrorFailsClosed() throws Exception {
        // First: load valid keys
        HttpResponse<String> validResponse = mockHttpResponse(200, VALID_JWKS_RESPONSE);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(validResponse);

        JwksRemoteKeyProvider provider = createProvider(3600);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: loading valid JWKS initially");
        PublicKey initialKey = provider.publicKeyFor("rsa-key-1");
        assertThat(initialKey).isNotNull();

        // Now: return HTTP 500
        HttpResponse<String> errorResponse = mockHttpResponse(500, "Internal Server Error");
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(errorResponse);

        // Expire cache and try refresh
        var expiresField = JwksRemoteKeyProvider.class.getDeclaredField("cacheExpiresAt");
        expiresField.setAccessible(true);
        expiresField.set(provider, Instant.EPOCH);

        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: cache expired, HTTP returns 500");
        // The provider should keep the stale cache
        PublicKey staleCachedKey = provider.publicKeyFor("rsa-key-1");
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: -> stale cache still available after HTTP 500, key resolved: {}",
                staleCachedKey.getAlgorithm());
        assertThat(staleCachedKey).isNotNull();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Key rotation: old kid phased out, new kid picked up
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("Key rotation: an unknown kid forces a refresh even while the cache is still fresh")
    void unknownKidForcesARefreshWhileTheCacheIsFresh() throws Exception {
        HttpResponse<String> initial = mockHttpResponse(200, VALID_JWKS_RESPONSE);
        HttpResponse<String> rotated = mockHttpResponse(200, JWKS_WITH_NEW_KEY);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(initial, rotated);

        JwksRemoteKeyProvider provider = createProvider(3600);
        assertThat(provider.publicKeyFor("rsa-key-1")).isNotNull();

        // The cache has an hour to live, but the auth service has rotated: a token with the new kid must work now
        assertThat(provider.publicKeyFor("rsa-key-3-new")).isNotNull();
    }

    @Test
    @DisplayName("Fetches are rate limited: random kids and an unreachable auth service do not cause a fetch per request")
    void fetchesAreRateLimited() throws Exception {
        HttpResponse<String> initial = mockHttpResponse(200, VALID_JWKS_RESPONSE);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(initial);
        var provider = new JwksRemoteKeyProvider(JWKS_URL, 3600, mockHttpClient, false, Duration.ofHours(1));

        assertThat(provider.publicKeyFor("rsa-key-1")).isNotNull();
        for (int i = 0; i < 20; i++) {
            final String kid = "random-" + i;
            assertThatThrownBy(() -> provider.publicKeyFor(kid)).isInstanceOf(IllegalArgumentException.class);
        }

        verify(mockHttpClient, times(1)).send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class));
    }

    @Test
    @DisplayName("Key rotation: new kid picked up after cache expiry without restart")
    void keyRotationPicksUpNewKidAfterCacheExpiry() throws Exception {
        // First: load initial keys
        HttpResponse<String> initialResponse = mockHttpResponse(200, VALID_JWKS_RESPONSE);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(initialResponse);

        JwksRemoteKeyProvider provider = createProvider(3600);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: loading initial JWKS with rsa-key-1 and rsa-key-2");
        PublicKey oldKey1 = provider.publicKeyFor("rsa-key-1");
        assertThat(oldKey1).isNotNull();

        // Now: return updated JWKS with key rotation (rsa-key-1 removed, rsa-key-3-new added)
        HttpResponse<String> rotatedResponse = mockHttpResponse(200, JWKS_WITH_NEW_KEY);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(rotatedResponse);

        // Expire cache
        var expiresField = JwksRemoteKeyProvider.class.getDeclaredField("cacheExpiresAt");
        expiresField.setAccessible(true);
        expiresField.set(provider, Instant.EPOCH);

        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: cache expired, new JWKS has rsa-key-2 and rsa-key-3-new");
        // Old key should still work (via cache)
        PublicKey oldKey2 = provider.publicKeyFor("rsa-key-2");
        assertThat(oldKey2).isNotNull();

        // New key should be available
        PublicKey newKey = provider.publicKeyFor("rsa-key-3-new");
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: -> new key rsa-key-3-new resolved successfully");
        assertThat(newKey).isNotNull();

        // Old key that was phased out should now fail
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: calling publicKeyFor('rsa-key-1') after it was phased out");
        assertThatThrownBy(() -> provider.publicKeyFor("rsa-key-1"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Unknown kid");
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: -> correctly rejected phased-out key");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Caching behavior: stale cache TTL
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("Cache TTL is respected: stale cache doesn't get used past its intended expiry")
    void cacheTtlIsRespected() throws Exception {
        // Create provider with 1-second TTL for testing
        HttpResponse<String> response1 = mockHttpResponse(200, VALID_JWKS_RESPONSE);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(response1);

        JwksRemoteKeyProvider shortCacheProvider = createProvider(1);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: loading JWKS with 1-second TTL");
        PublicKey key1 = shortCacheProvider.publicKeyFor("rsa-key-1");
        assertThat(key1).isNotNull();

        // Wait for cache to expire
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: cache set to expire in 1 second, waiting 1.5 seconds");
        try {
            Thread.sleep(1500);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        // Update JWKS on server (rsa-key-1 removed)
        HttpResponse<String> response2 = mockHttpResponse(200, JWKS_WITH_NEW_KEY);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(response2);

        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: cache expired, new JWKS available");
        // Should fetch new JWKS and reject old key
        PublicKey newKey = shortCacheProvider.publicKeyFor("rsa-key-3-new");
        assertThat(newKey).isNotNull();

        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: old rsa-key-1 should now be gone");
        assertThatThrownBy(() -> shortCacheProvider.publicKeyFor("rsa-key-1"))
                .isInstanceOf(IllegalArgumentException.class);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: -> cache TTL respected, old key expired");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Non-RSA keys are skipped
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("Non-RSA keys in JWKS (EC, etc.) are skipped, RSA-only constraint is enforced")
    void nonRsaKeysAreSkipped() throws Exception {
        HttpResponse<String> mockResponse = mockHttpResponse(200, JWKS_WITH_NON_RSA_KEY);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(mockResponse);

        JwksRemoteKeyProvider provider = createProvider(3600);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: JWKS contains only EC key, no RSA keys");
        // Requesting any key should fail
        assertThatThrownBy(() -> provider.publicKeyFor("ec-key-1"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Unknown kid");
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: -> non-RSA key correctly skipped");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // JWKS with missing required fields
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("JWKS entries with missing kid/n/e fields are skipped")
    void jwksEntriesWithMissingFieldsAreSkipped() throws Exception {
        HttpResponse<String> mockResponse = mockHttpResponse(200, JWKS_WITH_MISSING_FIELDS);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(mockResponse);

        JwksRemoteKeyProvider provider = createProvider(3600);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: JWKS entry missing 'kid' field");
        // allPublicKeysFor should return empty map since the entry was skipped
        var allKeys = provider.allPublicKeysFor("ACCESS");
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: -> invalid entry skipped, allKeys size={}", allKeys.size());
        assertThat(allKeys).isEmpty();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Missing 'keys' array in JWKS
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("JWKS response without 'keys' array fails gracefully (keeps stale cache)")
    void jwksWithoutKeysArrayFailsGracefully() throws Exception {
        // First: load valid keys
        HttpResponse<String> validResponse = mockHttpResponse(200, VALID_JWKS_RESPONSE);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(validResponse);

        JwksRemoteKeyProvider provider = createProvider(3600);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: loading valid JWKS initially");
        PublicKey initialKey = provider.publicKeyFor("rsa-key-1");
        assertThat(initialKey).isNotNull();

        // Now: return JWKS without 'keys' array
        HttpResponse<String> badResponse = mockHttpResponse(200, JWKS_WITHOUT_KEYS_ARRAY);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(badResponse);

        // Expire cache
        var expiresField = JwksRemoteKeyProvider.class.getDeclaredField("cacheExpiresAt");
        expiresField.setAccessible(true);
        expiresField.set(provider, Instant.EPOCH);

        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: cache expired, JWKS missing 'keys' array");
        // Should keep stale cache
        PublicKey staleCachedKey = provider.publicKeyFor("rsa-key-1");
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: -> stale cache still available, key resolved: {}",
                staleCachedKey.getAlgorithm());
        assertThat(staleCachedKey).isNotNull();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // allPublicKeysFor returns all cached keys
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("allPublicKeysFor() returns all RSA keys from cache")
    void allPublicKeysForReturnsAllKeys() throws Exception {
        HttpResponse<String> mockResponse = mockHttpResponse(200, VALID_JWKS_RESPONSE);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(mockResponse);

        JwksRemoteKeyProvider provider = createProvider(3600);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: loading JWKS with rsa-key-1 and rsa-key-2");
        var allKeys = provider.allPublicKeysFor("ACCESS");
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: -> allPublicKeysFor returned {} keys", allKeys.size());
        assertThat(allKeys).hasSize(2);
        assertThat(allKeys).containsKeys("rsa-key-1", "rsa-key-2");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Verify RSA algorithm specifically (algorithm confusion prevention)
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("Keys loaded from JWKS are RSA public keys (not misidentified as HMAC)")
    void keysAreRsaPublicKeysNotHmacSecret() throws Exception {
        HttpResponse<String> mockResponse = mockHttpResponse(200, VALID_JWKS_RESPONSE);
        when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(mockResponse);

        JwksRemoteKeyProvider provider = createProvider(3600);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: verifying key algorithm from JWKS");
        PublicKey key = provider.publicKeyFor("rsa-key-1");

        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: key algorithm = {}, format = {}",
                key.getAlgorithm(), key.getFormat());
        assertThat(key.getAlgorithm()).isEqualTo("RSA");
        assertThat(key).isInstanceOf(java.security.interfaces.RSAPublicKey.class);
        log.info("[tsk-auth-test] JwksRemoteKeyProviderTest: -> verified as RSA public key (not HMAC)");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Helper methods
    // ─────────────────────────────────────────────────────────────────────────

    private HttpResponse<String> mockHttpResponse(int statusCode, String body) {
        @SuppressWarnings("unchecked")
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(statusCode);
        // lenient: not every caller's code path under test reaches body() (e.g. an HTTP error
        // status that's rejected before the body is ever read) — strict stubbing would otherwise
        // fail those tests with UnnecessaryStubbingException even though the mock setup is correct.
        lenient().when(response.body()).thenReturn(body);
        return response;
    }
}
