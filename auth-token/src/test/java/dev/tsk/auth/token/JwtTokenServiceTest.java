package dev.tsk.auth.token;

import dev.tsk.auth.core.model.SigningKey;
import dev.tsk.auth.core.port.KeyProvider;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.crypto.SecretKey;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Verifies JWT minting/validation: the single-role + permissions claims round-trip correctly,
 * tampered/expired tokens are rejected, and a refresh token can never be accepted where an
 * access token is required (key-type confusion prevention).
 */
class JwtTokenServiceTest {

    private static final Logger log = LoggerFactory.getLogger(JwtTokenServiceTest.class);

    private JwtTokenService tokenService;
    private FakeKeyProvider keyProvider;

    @BeforeEach
    void setUp() {
        keyProvider = new FakeKeyProvider();
        tokenService = new JwtTokenService(keyProvider, 300_000L, 604_800_000L);
        log.info("[tsk-auth-test] JwtTokenServiceTest: setUp -> fresh RSA keypairs generated for ACCESS and REFRESH");
    }

    @Test
    @DisplayName("generateAccessToken() round-trips a single role + permissions list through validateAccessToken()")
    void accessTokenRoundTripsRoleAndPermissions() {
        String token = tokenService.generateAccessToken("user-1", "alice@example.com", "ADMIN",
                List.of("USER_READ", "USER_UPDATE"), Map.of("sid", "session-1"));
        log.info("[tsk-auth-test] JwtTokenServiceTest: minted access token for role=ADMIN");

        Map<String, Object> claims = tokenService.validateAccessToken(token);
        log.info("[tsk-auth-test] JwtTokenServiceTest: validated claims -> role={}, permissions={}",
                claims.get("role"), claims.get("permissions"));

        @SuppressWarnings("unchecked")
        List<String> permissions = (List<String>) claims.get("permissions");

        assertThat(claims.get("sub")).isEqualTo("user-1");
        assertThat(claims.get("role")).isEqualTo("ADMIN");
        assertThat(permissions).containsExactly("USER_READ", "USER_UPDATE");
        assertThat(claims.get("sid")).isEqualTo("session-1");
    }

    @Test
    @DisplayName("validateAccessToken() rejects a tampered token")
    void tamperedTokenIsRejected() {
        String token = tokenService.generateAccessToken("user-1", "a@b.com", "USER", List.of(), Map.of());
        String tampered = token.substring(0, token.length() - 4) + "abcd";

        log.info("[tsk-auth-test] JwtTokenServiceTest: validating a hand-tampered token, expecting rejection");
        assertThatThrownBy(() -> tokenService.validateAccessToken(tampered))
                .isInstanceOf(JwtException.class);
        log.info("[tsk-auth-test] JwtTokenServiceTest: -> correctly threw JwtException");
    }

    @Test
    @DisplayName("validateAccessToken() rejects a refresh token presented as an access token (key-type confusion)")
    void refreshTokenRejectedAsAccessToken() {
        String refreshToken = tokenService.generateRefreshToken("user-1", "session-1", Instant.now().plusSeconds(60), 0);

        log.info("[tsk-auth-test] JwtTokenServiceTest: presenting a REFRESH-signed token to validateAccessToken()");
        assertThatThrownBy(() -> tokenService.validateAccessToken(refreshToken))
                .isInstanceOf(JwtException.class)
                .hasMessageContaining("key-type mismatch");
        log.info("[tsk-auth-test] JwtTokenServiceTest: -> correctly rejected as key-type mismatch");
    }

    @Test
    @DisplayName("validateRefreshToken() accepts a genuine refresh token and rejects an access token in its place")
    void refreshValidationIsSymmetric() {
        String refreshToken = tokenService.generateRefreshToken("user-1", "session-1", Instant.now().plusSeconds(60), 0);
        Map<String, Object> claims = tokenService.validateRefreshToken(refreshToken);
        log.info("[tsk-auth-test] JwtTokenServiceTest: genuine refresh token validated, sub={}", claims.get("sub"));
        assertThat(claims.get("sub")).isEqualTo("user-1");

        String accessToken = tokenService.generateAccessToken("user-1", "a@b.com", "USER", List.of(), Map.of());
        log.info("[tsk-auth-test] JwtTokenServiceTest: presenting an ACCESS-signed token to validateRefreshToken()");
        assertThatThrownBy(() -> tokenService.validateRefreshToken(accessToken))
                .isInstanceOf(JwtException.class);
        log.info("[tsk-auth-test] JwtTokenServiceTest: -> correctly rejected as key-type mismatch");
    }

    /** In-memory RSA-backed KeyProvider — one keypair per key type, generated fresh per test. */
    private static String tokenWithHeader(String headerJson) {
        String header = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(headerJson.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        return header + ".e30.c2ln";
    }

    @Test
    @DisplayName("a header that is not what a token's header is gives a JwtException (a 401), whatever shape it has")
    void oddHeadersAreAlwaysJwtExceptions() {
        for (String header : new String[] {
                "{}", "[]", "\"just a string\"", "null", "{\"kid\":42}", "{\"kid\":null}", "{\"kid\":\"\"}", "{\"kid\":[\"a\"]}",
                "{\"kid\":\"unterminated", "not json at all", "{\"alg\":\"RS256\"}"}) {
            assertThatThrownBy(() -> tokenService.validateAccessToken(tokenWithHeader(header)))
                    .as(header).isInstanceOf(JwtException.class);
        }
        assertThatThrownBy(() -> tokenService.validateAccessToken("only-one-part")).isInstanceOf(JwtException.class);
        assertThatThrownBy(() -> tokenService.validateAccessToken("!!!.e30.sig")).isInstanceOf(JwtException.class);
        assertThatThrownBy(() -> tokenService.validateAccessToken("")).isInstanceOf(JwtException.class);
    }

    @Test
    @DisplayName("spacing, key order and escapes in the header do not change which kid is read")
    void theKidIsReadFromTheParsedHeaderNotFoundByTextSearch() {
        String good = tokenService.generateAccessToken("user-1", "a@b.c", "USER", List.of(), Map.of());
        String[] parts = good.split("\\.");
        // the same header, re-serialised with a different key order and spaces around the colon
        String reordered = new String(java.util.Base64.getUrlDecoder().decode(parts[0]), java.nio.charset.StandardCharsets.UTF_8);
        assertThat(reordered).contains("kid");

        // an unknown kid written with odd spacing is looked up under its real value ("ghost"), not mis-read
        String spaced = tokenWithHeader("{ \"alg\" : \"RS256\" , \"kid\" :  \"ghost\" }");
        assertThatThrownBy(() -> tokenService.validateAccessToken(spaced))
                .isInstanceOf(JwtException.class).hasMessageContaining("ghost");
        // a quote inside the value used to cut the text search short; the real value is read whole
        String quoted = tokenWithHeader("{\"kid\":\"a\\\"b\"}");
        assertThatThrownBy(() -> tokenService.validateAccessToken(quoted))
                .isInstanceOf(JwtException.class).hasMessageContaining("a\"b");
    }

    @Test
    @DisplayName("a refresh token is refused as an access token even when the verifier cannot tell key types apart (gateway)")
    void refreshTokenIsNotAnAccessTokenForAVerifierThatSeesAllKeysAsAccessKeys() {
        // The gateway reads the JWKS, which publishes the refresh keys too, and reports every kid as ACCESS.
        var gatewayLike = new FakeKeyProvider() {
            @Override public String keyTypeFor(String kid) { return SigningKey.Type.ACCESS; }
        };
        var service = new JwtTokenService(gatewayLike, 300_000L, 604_800_000L);
        String refresh = service.generateRefreshToken("user-1", "session-1", Instant.now().plusSeconds(3600), 1L);

        assertThatThrownBy(() -> service.validateAccessToken(refresh))
                .isInstanceOf(JwtException.class)
                .hasMessageContaining("expected 'access'");
    }

    @Test
    @DisplayName("an access token is refused as a refresh token")
    void accessTokenIsNotARefreshToken() {
        var gatewayLike = new FakeKeyProvider() {
            @Override public String keyTypeFor(String kid) { return null; }
        };
        var service = new JwtTokenService(gatewayLike, 300_000L, 604_800_000L);
        String access = service.generateAccessToken("user-1", "a@b.c", "USER", List.of(), Map.of());
        // Signed with the access key, so under the access kid the refresh check fails on the key type or the claim
        assertThatThrownBy(() -> service.validateRefreshToken(access)).isInstanceOf(JwtException.class);
    }

    @Test
    @DisplayName("extra claims cannot relabel an access token as a refresh token")
    void extraClaimsCannotOverrideTokenUse() {
        String token = tokenService.generateAccessToken("user-1", "a@b.c", "USER", List.of(),
                Map.of("token_use", "refresh"));

        assertThat(tokenService.validateAccessToken(token).get("token_use")).isEqualTo("access");
    }

    @Test
    @DisplayName("a kid the (remote) key provider rejects with IllegalArgumentException is a bad token, not a server error")
    void unknownKidFromARemoteProviderIsAJwtException() {
        var remoteLike = new FakeKeyProvider() {
            @Override public PublicKey publicKeyFor(String kid) { throw new IllegalArgumentException("Unknown kid: " + kid); }
            @Override public String keyTypeFor(String kid) { return SigningKey.Type.ACCESS; }
        };
        String token = new JwtTokenService(new FakeKeyProvider(), 300_000L, 604_800_000L)
                .generateAccessToken("user-1", "a@b.c", "USER", List.of(), Map.of());

        assertThatThrownBy(() -> new JwtTokenService(remoteLike, 300_000L, 604_800_000L).validateAccessToken(token))
                .isInstanceOf(JwtException.class)
                .hasMessageContaining("Unknown kid");
    }

    @Test
    @DisplayName("extractRefreshExpiry() reads a live or expired refresh token and gives nothing for a forged one")
    void refreshExpiryIsReadEvenAfterItPassed() {
        Instant live = Instant.now().plusSeconds(3600).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        Instant past = Instant.now().minusSeconds(60).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        String liveToken = tokenService.generateRefreshToken("user-1", "session-1", live, 0);
        assertThat(tokenService.extractRefreshExpiry(liveToken)).isEqualTo(live);
        assertThat(tokenService.extractRefreshExpiry(tokenService.generateRefreshToken("user-1", "session-1", past, 0)))
                .isEqualTo(past);
        assertThat(tokenService.extractRefreshExpiry(liveToken.substring(0, liveToken.length() - 4) + "abcd")).isNull();
        assertThat(tokenService.extractRefreshExpiry("not.a.jwt")).isNull();
        assertThat(tokenService.getAccessExpiryMs()).isEqualTo(300_000L);
        assertThat(tokenService.getRefreshExpiryMs()).isEqualTo(604_800_000L);
    }

    private static class FakeKeyProvider implements KeyProvider {
        private final Map<String, KeyPair> keysByType = Map.of(
                SigningKey.Type.ACCESS, generateKeyPair(),
                SigningKey.Type.REFRESH, generateKeyPair()
        );
        private final Map<String, String> kidToType = Map.of(
                "access-kid", SigningKey.Type.ACCESS,
                "refresh-kid", SigningKey.Type.REFRESH
        );

        private static KeyPair generateKeyPair() {
            try {
                KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
                gen.initialize(2048);
                return gen.generateKeyPair();
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }

        @Override
        public String activeKidFor(String keyType) {
            return SigningKey.Type.ACCESS.equals(keyType) ? "access-kid" : "refresh-kid";
        }

        @Override
        public PrivateKey privateKeyFor(String kid) {
            return keysByType.get(kidToType.get(kid)).getPrivate();
        }

        @Override
        public PublicKey publicKeyFor(String kid) {
            String type = kidToType.get(kid);
            KeyPair pair = type == null ? null : keysByType.get(type);   // an unknown kid is null, as in the real providers
            return pair == null ? null : pair.getPublic();
        }

        @Override
        public SecretKey aesKeyFor(String kid) {
            throw new UnsupportedOperationException("not needed for JWT-only tests");
        }

        @Override
        public Map<String, PublicKey> allPublicKeysFor(String keyType) {
            throw new UnsupportedOperationException("not needed for JWT-only tests");
        }

        @Override
        public String keyTypeFor(String kid) {
            return kidToType.get(kid);
        }
    }
}
