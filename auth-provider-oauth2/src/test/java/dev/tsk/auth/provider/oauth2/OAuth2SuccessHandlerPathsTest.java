package dev.tsk.auth.provider.oauth2;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.mfa.FactorService;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.CookieEncryptor;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.TokenService;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.util.AuthCookies;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Where a social sign-in ends up when something is missing, MFA is due, or a login rule stops it. */
class OAuth2SuccessHandlerPathsTest {

    private static final String BASE = "https://app.example.com";

    private final SessionStore sessions = mock(SessionStore.class);
    private final TokenService tokens = mock(TokenService.class);
    private final UserStore users = mock(UserStore.class);
    private final AuthEventPublisher events = mock(AuthEventPublisher.class);
    private final AuthStateStore states = mock(AuthStateStore.class);
    private final BaseUser user = new BaseUser();

    @BeforeEach
    void setUp() {
        user.setId("u1");
        user.setEmail("u1@x.com");
        when(users.findById("u1")).thenReturn(Optional.of(user));
        when(sessions.create(any())).thenAnswer(i -> i.getArgument(0));
        when(tokens.getRefreshExpiryMs()).thenReturn(604_800_000L);
        when(tokens.getAccessExpiryMs()).thenReturn(300_000L);
        when(tokens.generateAccessToken(any(), any(), any(), any(), any())).thenReturn("access");
        when(tokens.generateRefreshToken(any(), any(), any(), anyLong())).thenReturn("refresh");
    }

    private OAuth2SuccessHandler handler(FactorService factors, ObjectMapper json, RelationshipPort rel,
                                         RolePermissionPort perms) {
        CookieEncryptor cookies = mock(CookieEncryptor.class);
        when(cookies.encrypt(anyString())).thenReturn("enc");
        OAuth2SuccessHandler h = new OAuth2SuccessHandler(tokens, sessions, users, cookies, events, json, rel, perms,
                states, factors, new AuthCookies("_rf", "_sid", "/v1/auth", "/", false, "Strict", null), BASE, null);
        h.setIds(IdAssigner.withDefaults());
        return h;
    }

    private OAuth2SuccessHandler handler() {
        return handler(null, new ObjectMapper(), null, null);
    }

    private MockHttpServletResponse signIn(OAuth2SuccessHandler h, Map<String, Object> attrs) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr("203.0.113.9");
        req.addHeader("X-Forwarded-For", "198.51.100.7");
        Authentication auth = mock(Authentication.class);
        Map<String, Object> all = new HashMap<>(attrs);
        all.putIfAbsent("sub", "x");
        when(auth.getPrincipal()).thenReturn(new DefaultOAuth2User(List.of(), all, "sub"));
        MockHttpServletResponse res = new MockHttpServletResponse();
        h.onAuthenticationSuccess(req, res, auth);
        return res;
    }

    private static Map<String, Object> as(String userId) {
        return Map.of("userId", userId, "tskProvider", "google", "tskNewUser", false);
    }

    @Test
    void aPrincipalWithoutAUserOrAnUnknownUserIsSentToTheErrorPage() throws Exception {
        assertThat(signIn(handler(), Map.of()).getRedirectedUrl()).isEqualTo(BASE + "/auth/error?reason=oauth2_user_missing");
        assertThat(signIn(handler(), as("ghost")).getRedirectedUrl()).isEqualTo(BASE + "/auth/error?reason=user_not_found");
        verify(sessions, never()).create(any());
    }

    @Test
    void anMfaUserWithNothingToVerifyIsRefused() throws Exception {
        user.setMfaEnabled(true);
        assertThat(signIn(handler(), as("u1")).getRedirectedUrl()).isEqualTo(BASE + "/auth/mfa?error=unavailable");
        verify(sessions, never()).create(any());
    }

    @Test
    void anMfaUserIsSentToTheChallengeEvenWhenSendingFails() throws Exception {
        user.setMfaEnabled(true);
        Factor totp = new Factor();
        totp.setId("FA1");
        totp.setType("TOTP");
        FactorService factors = mock(FactorService.class);
        when(factors.activeFactors("u1")).thenReturn(List.of(totp));
        when(factors.defaultFactor(List.of(totp))).thenReturn(Optional.of(totp));
        doThrow(new IllegalStateException("sms down")).when(factors).challenge(eq(user), eq(totp), anyString());

        MockHttpServletResponse res = signIn(handler(factors, new ObjectMapper(), null, null), as("u1"));

        ArgumentCaptor<AuthState> state = ArgumentCaptor.forClass(AuthState.class);
        verify(states).put(anyString(), state.capture(), any());
        assertThat(state.getValue().getStep()).isEqualTo(AuthState.Step.MFA_PENDING);
        assertThat(state.getValue().getPrimaryType()).isEqualTo("OAUTH2");
        assertThat(res.getRedirectedUrl()).startsWith(BASE + "/auth/mfa?stateId=" + state.getValue().getId())
                .endsWith("&mfaType=TOTP");
        ArgumentCaptor<AuthEvent> event = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events).publish(event.capture());
        assertThat(event.getValue().type()).isEqualTo(EventType.MFA_CHALLENGE_ISSUED);
        verify(sessions, never()).create(any());
    }

    @Test
    void aLoginRuleCanStopASocialSignIn() throws Exception {
        OAuth2SuccessHandler h = handler();
        h.setLoginPolicy((u, source, ip) -> "subscription suspended");
        h.setClientIpResolver((remote, headers) -> headers.apply("X-Forwarded-For").get(0));
        assertThat(signIn(h, as("u1")).getRedirectedUrl())
                .isEqualTo(BASE + "/auth/error?reason=login_not_allowed&detail=subscription+suspended");
    }

    @Test
    @SuppressWarnings("unchecked")
    void globalRolesBecomeTokenClaimsAndAPayloadThatCannotBeWrittenStillSignsIn() throws Exception {
        RelationshipPort rel = mock(RelationshipPort.class);
        when(rel.findBySubjectAndResource(PrincipalRef.user("u1"), ResourceRef.global())).thenReturn(Set.of(
                new Relationship("RL1", PrincipalRef.user("u1"), ResourceRef.global(), "admin", null, null, null, null)));
        RolePermissionPort perms = mock(RolePermissionPort.class);
        when(perms.permissionsForRole("admin")).thenReturn(Set.of(Permission.parse("plan:write")));
        ObjectMapper broken = mock(ObjectMapper.class);
        when(broken.writeValueAsString(any())).thenThrow(new JsonProcessingException("no") { });

        MockHttpServletResponse res = signIn(handler(null, broken, rel, perms), as("u1"));

        ArgumentCaptor<Map<String, Object>> claims = ArgumentCaptor.forClass(Map.class);
        verify(tokens).generateAccessToken(any(), any(), any(), any(), claims.capture());
        assertThat((List<String>) claims.getValue().get("roles")).containsExactly("admin");
        assertThat(res.getRedirectedUrl()).startsWith(BASE);
    }
}
