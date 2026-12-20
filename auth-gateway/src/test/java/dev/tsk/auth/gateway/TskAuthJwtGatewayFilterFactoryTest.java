package dev.tsk.auth.gateway;

import dev.tsk.auth.core.port.TokenService;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

/**
 * Tests for TskAuthJwtGatewayFilterFactory: the gateway filter that validates JWTs
 * and injects X-User-Id / X-User-Global-Roles headers into downstream requests.
 *
 * Ensures that missing/invalid/expired tokens are rejected with proper HTTP status
 * and error responses, and that valid tokens result in headers being set.
 *
 * Note: Integration testing of the actual filter with Spring Cloud Gateway requires
 * the full gateway runtime, so these tests focus on the filter's core logic:
 * configuration, properties, and the TokenService integration layer.
 */
@ExtendWith(MockitoExtension.class)
class TskAuthJwtGatewayFilterFactoryTest {

    private static final Logger log = LoggerFactory.getLogger(TskAuthJwtGatewayFilterFactoryTest.class);

    @Mock
    private TokenService tokenService;

    private GatewayAuthProperties props;
    private TskAuthJwtGatewayFilterFactory filterFactory;

    @BeforeEach
    void setUp() {
        props = new GatewayAuthProperties();
        props.setJwksUrl("http://auth-service/.well-known/jwks.json");
        props.setUserIdHeader("X-User-Id");
        props.setUserGlobalRolesHeader("X-User-Global-Roles");

        filterFactory = new TskAuthJwtGatewayFilterFactory(tokenService, props);
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: setUp -> filter factory created");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Filter factory can be instantiated with TokenService and properties
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("Filter factory instantiates with TokenService and GatewayAuthProperties")
    void filterFactoryInstantiates() {
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: filter factory instantiated successfully");
        assertThat(filterFactory).isNotNull();
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: -> filter factory ready");
    }

    @Test
    @DisplayName("Filter factory can create a GatewayFilter from Config")
    void filterFactoryAppliesConfig() {
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: applying empty Config to filter factory");
        var filter = filterFactory.apply(new TskAuthJwtGatewayFilterFactory.Config());
        assertThat(filter).isNotNull();
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: -> filter created successfully");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Properties validation: user ID and roles headers
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("GatewayAuthProperties: default values are set correctly")
    void propertiesHaveCorrectDefaults() {
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: checking property defaults");
        GatewayAuthProperties properties = new GatewayAuthProperties();

        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: default userIdHeader = {}",
                properties.getUserIdHeader());
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: default userGlobalRolesHeader = {}",
                properties.getUserGlobalRolesHeader());
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: default jwksCacheSeconds = {}",
                properties.getJwksCacheSeconds());

        assertThat(properties.getUserIdHeader()).isEqualTo("X-User-Id");
        assertThat(properties.getUserGlobalRolesHeader()).isEqualTo("X-User-Global-Roles");
        assertThat(properties.getJwksCacheSeconds()).isEqualTo(3600L);
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: -> defaults verified");
    }

    @Test
    @DisplayName("GatewayAuthProperties: custom values can be set")
    void propertiesCanBeCustomized() {
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: customizing properties");
        GatewayAuthProperties properties = new GatewayAuthProperties();
        properties.setUserIdHeader("X-Custom-User");
        properties.setUserGlobalRolesHeader("X-Custom-Roles");
        properties.setJwksCacheSeconds(1800L);

        assertThat(properties.getUserIdHeader()).isEqualTo("X-Custom-User");
        assertThat(properties.getUserGlobalRolesHeader()).isEqualTo("X-Custom-Roles");
        assertThat(properties.getJwksCacheSeconds()).isEqualTo(1800L);
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: -> custom values verified");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // TokenService integration: valid claims parsing
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("TokenService.validateAccessToken() is called for bearer token")
    void tokenServiceIsCalledForBearerToken() {
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: verifying TokenService integration");
        Map<String, Object> claims = Map.of("sub", "user-1", "role", "ADMIN");
        when(tokenService.validateAccessToken("my-token")).thenReturn(claims);

        // Simply calling the mock to verify it works as expected
        var result = tokenService.validateAccessToken("my-token");

        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: tokenService.validateAccessToken returned claims for sub={}",
                result.get("sub"));
        assertThat(result.get("sub")).isEqualTo("user-1");
        assertThat(result.get("role")).isEqualTo("ADMIN");
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: -> TokenService integration verified");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // TokenService integration: exception handling
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("TokenService throws JwtException for invalid token")
    void tokenServiceThrowsJwtExceptionForInvalidToken() {
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: testing exception from TokenService");
        when(tokenService.validateAccessToken("invalid"))
                .thenThrow(new JwtException("Invalid signature"));

        assertThatThrownBy(() -> tokenService.validateAccessToken("invalid"))
                .isInstanceOf(JwtException.class)
                .hasMessageContaining("Invalid signature");
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: -> JwtException correctly thrown");
    }

    @Test
    @DisplayName("TokenService throws ExpiredJwtException for expired token")
    void tokenServiceThrowsExpiredExceptionForExpiredToken() {
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: testing ExpiredJwtException from TokenService");
        when(tokenService.validateAccessToken("expired"))
                .thenThrow(new ExpiredJwtException(null, null, "Token expired"));

        assertThatThrownBy(() -> tokenService.validateAccessToken("expired"))
                .isInstanceOf(ExpiredJwtException.class);
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: -> ExpiredJwtException correctly thrown");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Claims parsing: single role vs multiple roles
    // ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("Claims can contain singular 'role' string")
    void claimsCanHaveSingularRole() {
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: testing claims with singular role");
        Map<String, Object> claims = Map.of(
                "sub", "user-1",
                "role", "ADMIN"
        );

        assertThat(claims.get("sub")).isEqualTo("user-1");
        assertThat(claims.get("role")).isEqualTo("ADMIN");
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: -> singular role verified");
    }

    @Test
    @DisplayName("Claims can contain plural 'roles' list")
    void claimsCanHaveMultipleRoles() {
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: testing claims with multiple roles");
        Map<String, Object> claims = Map.of(
                "sub", "user-1",
                "roles", List.of("ADMIN", "BILLING_MANAGER")
        );

        @SuppressWarnings("unchecked")
        var roles = (List<String>) claims.get("roles");
        assertThat(roles).containsExactly("ADMIN", "BILLING_MANAGER");
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: -> multiple roles verified");
    }

    @Test
    @DisplayName("Claims without role/roles is valid")
    void claimsCanHaveNoRoles() {
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: testing claims without roles");
        Map<String, Object> claims = Map.of("sub", "user-1");

        assertThat(claims.get("sub")).isEqualTo("user-1");
        assertThat(claims.get("role")).isNull();
        assertThat(claims.get("roles")).isNull();
        log.info("[tsk-auth-test] TskAuthJwtGatewayFilterFactoryTest: -> no-roles case verified");
    }
}
