package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.orchestrator.AuthOrchestrator;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter;
import dev.tsk.auth.core.model.AuthStepResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SessionsLoginStartRateLimitTest {

    private AuthOrchestrator orchestrator;
    private TskSessionsController controller;

    @BeforeEach
    void setUp() {
        orchestrator = mock(AuthOrchestrator.class);
        when(orchestrator.identify(anyString(), any())).thenReturn(AuthStepResult.pending("L1", "PASSWORD"));
        controller = new TskSessionsController(orchestrator, new ClientIpExtractor(false, "X-Forwarded-For", List.of()),
                new dev.tsk.auth.core.util.AuthCookies("_rf", "_sid", "/v1/auth", "/", true, "Strict", null));
        controller.setLoginStartLimit(new InMemoryRateLimiter(), 3, Duration.ofMinutes(1));
    }

    private static MockHttpServletRequest from(String ip) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/v1/auth/sessions");
        request.setRemoteAddr(ip);
        return request;
    }

    private static SessionsApi.StartLoginRequest body() {
        SessionsApi.StartLoginRequest r = new SessionsApi.StartLoginRequest();
        r.setIdentifier("someone@x.com");
        r.setMethod("password");
        return r;
    }

    @Test
    void pastTheLimit_isRefusedWith429_andNoLoginStateIsCreated() {
        for (int i = 0; i < 3; i++) {
            assertThat(controller.start(body(), from("203.0.113.9")).getStatusCode()).isEqualTo(HttpStatus.CREATED);
        }
        ResponseEntity<?> refused = controller.start(body(), from("203.0.113.9"));

        assertThat(refused.getStatusCode()).isEqualTo(HttpStatus.TOO_MANY_REQUESTS);
        assertThat(Long.parseLong(refused.getHeaders().getFirst("Retry-After"))).isBetween(1L, 60L);
        verify(orchestrator, times(3)).identify(anyString(), any());
    }

    @Test
    void theLimitIsPerAddress() {
        for (int i = 0; i < 3; i++) controller.start(body(), from("203.0.113.9"));
        assertThat(controller.start(body(), from("198.51.100.4")).getStatusCode()).isEqualTo(HttpStatus.CREATED);
    }

    @Test
    void zeroSwitchesTheLimitOff() {
        controller.setLoginStartLimit(new InMemoryRateLimiter(), 0, Duration.ofMinutes(1));
        for (int i = 0; i < 20; i++) {
            assertThat(controller.start(body(), from("203.0.113.9")).getStatusCode()).isEqualTo(HttpStatus.CREATED);
        }
    }
}
