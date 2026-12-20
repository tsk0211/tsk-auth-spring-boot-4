package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.orchestrator.AuthOrchestrator;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** {@code POST /sessions/passkeys}: off answers 404; on, a login id and the browser options; limited per address. */
class SessionsPasskeyStartTest {

    private AuthOrchestrator orchestrator;
    private TskSessionsController controller;

    @BeforeEach
    void setUp() {
        orchestrator = mock(AuthOrchestrator.class);
        controller = new TskSessionsController(orchestrator, new ClientIpExtractor(false, "X-Forwarded-For", List.of()),
                new dev.tsk.auth.core.util.AuthCookies("_rf", "_sid", "/v1/auth", "/", true, "Strict", null));
    }

    private static MockHttpServletRequest from(String ip) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/v1/auth/sessions/passkeys");
        request.setRemoteAddr(ip);
        return request;
    }

    @Test
    void offAnswers404() {
        when(orchestrator.startPasskeyLogin()).thenReturn(Optional.empty());
        assertThat(controller.startPasskey(from("203.0.113.9")).getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
    }

    @Test
    @SuppressWarnings("unchecked")
    void onAnswersWithTheLoginAndTheBrowserOptions() {
        Map<String, Object> options = Map.of("publicKey", Map.of("challenge", "abc"));
        when(orchestrator.startPasskeyLogin())
                .thenReturn(Optional.of(new AuthOrchestrator.PasskeyLoginStart("ls1", options)));

        ResponseEntity<?> response = controller.startPasskey(from("203.0.113.9"));

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        assertThat(response.getHeaders().getLocation()).hasToString("/v1/auth/sessions/ls1");
        assertThat((Map<String, Object>) response.getBody())
                .containsEntry("id", "ls1").containsEntry("status", "pending")
                .containsEntry("next", "PASSKEY").containsEntry("challenge", options);
    }

    @Test
    void sharesThePerAddressLimitWithStartingALogin() {
        when(orchestrator.startPasskeyLogin())
                .thenReturn(Optional.of(new AuthOrchestrator.PasskeyLoginStart("ls1", Map.of())));
        controller.setLoginStartLimit(new InMemoryRateLimiter(), 2, Duration.ofMinutes(1));

        controller.startPasskey(from("203.0.113.9"));
        controller.startPasskey(from("203.0.113.9"));
        ResponseEntity<?> refused = controller.startPasskey(from("203.0.113.9"));

        assertThat(refused.getStatusCode()).isEqualTo(HttpStatus.TOO_MANY_REQUESTS);
        verify(orchestrator, times(2)).startPasskeyLogin();
    }
}
