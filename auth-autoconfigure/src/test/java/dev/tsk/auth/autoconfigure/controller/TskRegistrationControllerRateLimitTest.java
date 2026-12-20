package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.registration.RegistrationService;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter;
import dev.tsk.auth.core.model.BaseUser;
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

class TskRegistrationControllerRateLimitTest {

    private RegistrationService service;
    private TskRegistrationController controller;

    @BeforeEach
    void setUp() {
        service = mock(RegistrationService.class);
        BaseUser made = new BaseUser();
        made.setId("U1");
        made.setEmail("new@x.com");
        when(service.register(anyString(), any(), anyString(), any(), any())).thenReturn(made);
        controller = new TskRegistrationController(service);
        controller.setRateLimit(new InMemoryRateLimiter(), new ClientIpExtractor(false, "X-Forwarded-For", List.of()), 3, Duration.ofHours(1));
    }

    private static MockHttpServletRequest from(String ip) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr(ip);
        return request;
    }

    private static RegistrationApi.RegisterRequest body() {
        RegistrationApi.RegisterRequest r = new RegistrationApi.RegisterRequest();
        r.setEmail("new@x.com");
        r.setPassword("long-enough-1");
        return r;
    }

    @Test
    void thePastTheLimitSignUpIsRefusedWith429AndARetryAfter_andNothingIsCreated() {
        for (int i = 0; i < 3; i++) assertThat(controller.register(body(), from("203.0.113.9")).getStatusCode()).isEqualTo(HttpStatus.CREATED);

        ResponseEntity<?> refused = controller.register(body(), from("203.0.113.9"));

        assertThat(refused.getStatusCode()).isEqualTo(HttpStatus.TOO_MANY_REQUESTS);
        assertThat(Long.parseLong(refused.getHeaders().getFirst("Retry-After"))).isBetween(1L, 3600L);
        verify(service, times(3)).register(anyString(), any(), anyString(), any(), any());
    }

    @Test
    void theLimitIsPerAddress() {
        for (int i = 0; i < 3; i++) controller.register(body(), from("203.0.113.9"));

        assertThat(controller.register(body(), from("198.51.100.4")).getStatusCode()).isEqualTo(HttpStatus.CREATED);
    }

    @Test
    void zeroSwitchesTheLimitOff() {
        controller.setRateLimit(new InMemoryRateLimiter(), new ClientIpExtractor(false, "X-Forwarded-For", List.of()), 0, Duration.ofHours(1));
        for (int i = 0; i < 50; i++) assertThat(controller.register(body(), from("203.0.113.9")).getStatusCode()).isEqualTo(HttpStatus.CREATED);
    }

    @Test
    void aSpoofedForwardedHeaderDoesNotGiveAFreshAllowance() {
        // trust-proxy is off, so the header is ignored: ten different "clients" are still one address
        for (int i = 0; i < 3; i++) {
            MockHttpServletRequest request = from("203.0.113.9");
            request.addHeader("X-Forwarded-For", "6.6.6." + i);
            controller.register(body(), request);
        }
        MockHttpServletRequest again = from("203.0.113.9");
        again.addHeader("X-Forwarded-For", "6.6.6.99");

        assertThat(controller.register(body(), again).getStatusCode()).isEqualTo(HttpStatus.TOO_MANY_REQUESTS);
        verify(service, times(3)).register(anyString(), any(), anyString(), any(), any());
    }

    @Test
    void aRefusedSignUpIsAuditedAsRateLimited() {
        dev.tsk.auth.core.port.AuthEventPublisher events = org.mockito.Mockito.mock(dev.tsk.auth.core.port.AuthEventPublisher.class);
        controller.setEventPublisher(events);
        for (int i = 0; i < 3; i++) controller.register(body(), from("203.0.113.9"));

        controller.register(body(), from("203.0.113.9"));

        org.mockito.ArgumentCaptor<dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent> e =
                org.mockito.ArgumentCaptor.forClass(dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent.class);
        org.mockito.Mockito.verify(events).publish(e.capture());
        assertThat(e.getValue().type()).isEqualTo(dev.tsk.auth.core.port.AuthEventPublisher.EventType.RATE_LIMITED);
        assertThat(e.getValue().success()).isFalse();
        assertThat(e.getValue().ipAddress()).isEqualTo("203.0.113.9");
        assertThat(e.getValue().metadata()).containsEntry("limit", "sign-up");
    }
}
