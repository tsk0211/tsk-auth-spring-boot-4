package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.OAuth2ClientStore;
import dev.tsk.auth.core.port.TokenService;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The OAuth2 token endpoint answers each request with the RFC 6749 shape its outcome calls for. */
class ClientCredentialsEndpointTest {

    private final ClientCredentialsService service = mock(ClientCredentialsService.class);
    private final TskClientCredentialsController controller = new TskClientCredentialsController(service);

    private static MultiValueMap<String, String> form(String... pairs) {
        MultiValueMap<String, String> m = new LinkedMultiValueMap<>();
        for (int i = 0; i < pairs.length; i += 2) m.add(pairs[i], pairs[i + 1]);
        return m;
    }

    @Test
    void validCredentialsGetABearerToken() {
        when(service.issueToken("c1", "s1", List.of("orders:read", "orders:write"))).thenReturn(Optional.of("jwt"));
        ResponseEntity<Map<String, Object>> r = controller.token(form("grant_type", "client_credentials",
                "client_id", "c1", "client_secret", "s1", "scope", " orders:read  orders:write "));
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(r.getBody()).containsEntry("access_token", "jwt").containsEntry("token_type", "Bearer")
                .containsEntry("expires_in", 300);
    }

    @Test
    void withoutAScopeTheClientsOwnScopesApply() {
        when(service.issueToken("c1", "s1", null)).thenReturn(Optional.of("jwt"));
        controller.token(form("grant_type", "client_credentials", "client_id", "c1", "client_secret", "s1"));
        verify(service).issueToken("c1", "s1", null);
    }

    @Test
    void eachRefusalNamesItsRfcError() {
        assertThat(controller.token(form("grant_type", "password")).getBody()).containsEntry("error", "unsupported_grant_type");
        assertThat(controller.token(form("grant_type", "client_credentials", "client_id", "c1")).getBody())
                .containsEntry("error", "invalid_request");
        when(service.issueToken(eq("c1"), eq("bad"), any())).thenReturn(Optional.empty());
        ResponseEntity<Map<String, Object>> wrong = controller.token(form("grant_type", "client_credentials",
                "client_id", "c1", "client_secret", "bad"));
        assertThat(wrong.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(wrong.getBody()).containsEntry("error", "invalid_client");

        when(service.issueToken(eq("c1"), eq("s1"), any())).thenThrow(new ClientCredentialsService.ScopeNotPermittedException("admin"));
        ResponseEntity<Map<String, Object>> scope = controller.token(form("grant_type", "client_credentials",
                "client_id", "c1", "client_secret", "s1", "scope", "admin"));
        assertThat(scope.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(scope.getBody()).containsEntry("error", "invalid_scope");
    }

    @Test
    void clientCredentialsComeUpWhenSwitchedOnWithAClientStore() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(M2mAutoConfiguration.class))
                .withBean(OAuth2ClientStore.class, () -> mock(OAuth2ClientStore.class))
                .withBean(TokenService.class, () -> mock(TokenService.class))
                .withBean(AuthEventPublisher.class, () -> mock(AuthEventPublisher.class))
                .withPropertyValues("tsk.auth.providers.m2m.client-credentials-enabled=true")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).hasSingleBean(ClientCredentialsService.class)
                            .hasSingleBean(TskClientCredentialsController.class)
                            .hasSingleBean(TskOAuthClientAdminController.class);
                });
    }
}
