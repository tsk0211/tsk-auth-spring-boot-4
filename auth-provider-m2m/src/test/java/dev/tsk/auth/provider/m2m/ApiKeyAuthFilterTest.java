package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.model.ApiKey;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.Clock;
import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

class ApiKeyAuthFilterTest {

    private FakeApiKeyStore store;
    private ApiKeyService service;
    private AuthEventPublisher events;
    private String rawKey;
    private ApiKey record;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        store = new FakeApiKeyStore();
        service = new ApiKeyService(store);
        events = mock(AuthEventPublisher.class);
        ApiKeyService.CreationResult created = service.create("u1", "ci", List.of("project:read"), null);
        rawKey = created.rawKey();
        record = created.record();
    }

    @AfterEach
    void tearDown() { SecurityContextHolder.clearContext(); }

    private void call(ApiKeyAuthFilter filter, String key) throws Exception {
        SecurityContextHolder.clearContext();
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader("X-API-Key", key);
        filter.doFilter(req, new MockHttpServletResponse(), new MockFilterChain());
    }

    private List<AuthEvent> published(int times) {
        ArgumentCaptor<AuthEvent> c = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events, times(times)).publish(c.capture());
        return c.getAllValues();
    }

    @Test
    void aValidKeyAuthenticatesAsItsOwnerWithItsScopesAndPublishesApiKeyUsedNotLoginSuccess() throws Exception {
        call(new ApiKeyAuthFilter(service, events), rawKey);

        var auth = SecurityContextHolder.getContext().getAuthentication();
        assertThat(auth.getName()).isEqualTo("u1");
        assertThat(auth.getAuthorities()).extracting(Object::toString).containsExactly("SCOPE_project:read");

        AuthEvent e = published(1).get(0);
        assertThat(e.type()).isEqualTo(EventType.API_KEY_USED);        // must not look like a person signing in
        assertThat(e.metadata()).containsEntry("keyId", record.getId());
    }

    @Test
    void aKeyWithNoStoredScopesIsUnrestrictedAndOneWithAnEmptyListMatchesNothing() throws Exception {
        record.setScopes(null);
        call(new ApiKeyAuthFilter(service, events), rawKey);
        assertThat(SecurityContextHolder.getContext().getAuthentication().getAuthorities())
                .extracting(Object::toString).containsExactly("SCOPE_all");

        record.setScopes(List.of());
        call(new ApiKeyAuthFilter(service, events), rawKey);
        // Never an empty authority list: that would be indistinguishable from a normal user.
        assertThat(SecurityContextHolder.getContext().getAuthentication().getAuthorities())
                .extracting(Object::toString).containsExactly("SCOPE_none");
    }

    @Test
    void anUnknownKeyIsALoginFailureAndAuthenticatesNothing() throws Exception {
        call(new ApiKeyAuthFilter(service, events), "tsk_ak_doesNotExist");
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        assertThat(published(1).get(0).type()).isEqualTo(EventType.LOGIN_FAILURE);
    }

    @Test
    void aKeyStopsWorkingWhenItsOwnerIsSuspendedOrDeleted() throws Exception {
        dev.tsk.auth.core.port.UserStore users = mock(dev.tsk.auth.core.port.UserStore.class);
        var owner = new dev.tsk.auth.core.model.BaseUser();
        owner.setId("u1");
        owner.setStatus("ACTIVE");
        org.mockito.Mockito.when(users.findById("u1")).thenReturn(java.util.Optional.of(owner));
        ApiKeyAuthFilter filter = new ApiKeyAuthFilter(service, events, new ApiKeyRateMonitor(), null, users);

        call(filter, rawKey);
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();

        owner.setStatus("SUSPENDED");
        call(filter, rawKey);
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();

        owner.setStatus("ACTIVE");
        owner.setDeleted(true);
        call(filter, rawKey);
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();

        org.mockito.Mockito.when(users.findById("u1")).thenReturn(java.util.Optional.empty());
        call(filter, rawKey);
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void crossingTheRateThresholdRaisesOneAnomalyEventWithTheCount() throws Exception {
        ApiKeyAuthFilter filter = new ApiKeyAuthFilter(service, events,
                new ApiKeyRateMonitor(3, Duration.ofMinutes(10), Clock.systemUTC()));

        for (int i = 0; i < 6; i++) call(filter, rawKey);

        List<AuthEvent> all = published(7);                              // 6 x API_KEY_USED + 1 anomaly
        List<AuthEvent> anomalies = all.stream().filter(e -> e.type() == EventType.API_KEY_RATE_ANOMALY).toList();
        assertThat(anomalies).hasSize(1);
        assertThat(anomalies.get(0).userId()).isEqualTo("u1");
        assertThat(anomalies.get(0).metadata()).containsEntry("keyId", record.getId()).containsEntry("callsPerMinute", "4");
    }

    @Test
    void anAlreadyAuthenticatedRequestIsLeftAlone() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader("X-API-Key", rawKey);
        SecurityContextHolder.getContext().setAuthentication(
                new org.springframework.security.authentication.UsernamePasswordAuthenticationToken("someone", null, List.of()));
        new ApiKeyAuthFilter(service, events).doFilter(req, new MockHttpServletResponse(), new MockFilterChain());

        assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("someone");
        verify(events, times(0)).publish(any());
    }

    // ── strict mode: a key must not be a way around email verification ───────

    private MockHttpServletResponse callGated(dev.tsk.auth.core.port.VerifiedEmailGate gate, String method, String path) throws Exception {
        SecurityContextHolder.clearContext();
        MockHttpServletRequest req = new MockHttpServletRequest(method, path);
        req.addHeader("X-API-Key", rawKey);
        MockHttpServletResponse res = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        new ApiKeyAuthFilter(service, events, new ApiKeyRateMonitor(), gate).doFilter(req, res, chain);
        return res;
    }

    @Test
    void aKeyWhoseOwnerIsNotVerifiedIsRefusedWith403AndAuthenticatesNothing() throws Exception {
        var seen = new java.util.ArrayList<String>();
        MockHttpServletResponse res = callGated((userId, method, path) -> { seen.add(userId + " " + method + " " + path); return true; }, "POST", "/api/orders");
        assertThat(res.getStatus()).isEqualTo(403);
        assertThat(res.getContentAsString()).contains("EMAIL_NOT_VERIFIED").contains("verify your email");
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        assertThat(seen).containsExactly("u1 POST /api/orders");
        verify(events, never()).publish(org.mockito.ArgumentMatchers.argThat(e -> e.type() == EventType.API_KEY_USED));
    }

    @Test
    void aVerifiedOwnersKeyWorksAndNoGateMeansNoCheck() throws Exception {
        assertThat(callGated((u, m, p) -> false, "GET", "/api/orders").getStatus()).isEqualTo(200);
        assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("u1");
        assertThat(callGated(null, "GET", "/api/orders").getStatus()).isEqualTo(200);
        assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("u1");
    }
}
