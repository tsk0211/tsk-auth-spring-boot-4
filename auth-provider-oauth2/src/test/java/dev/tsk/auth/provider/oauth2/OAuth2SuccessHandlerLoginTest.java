package dev.tsk.auth.provider.oauth2;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.notify.NewDeviceAlerts;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.CookieEncryptor;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.TokenService;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Social login must carry the same email_verified claim and raise the same new-device alert as password login. */
class OAuth2SuccessHandlerLoginTest {

    private static final String WIN_CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36";
    private static final String IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1";

    private SessionStore sessions;
    private TokenService tokens;
    private UserStore users;
    private AuthEventPublisher events;
    private BaseUser user;

    @BeforeEach
    void setUp() {
        sessions = mock(SessionStore.class);
        tokens = mock(TokenService.class);
        users = mock(UserStore.class);
        events = mock(AuthEventPublisher.class);
        user = new BaseUser();
        user.setId("u1");
        user.setEmail("u1@x.com");
        when(users.findById("u1")).thenReturn(Optional.of(user));
        when(sessions.create(any())).thenAnswer(i -> i.getArgument(0));
        when(tokens.getRefreshExpiryMs()).thenReturn(604_800_000L);
        when(tokens.getAccessExpiryMs()).thenReturn(300_000L);
        when(tokens.generateAccessToken(any(), any(), any(), any(), any())).thenReturn("access");
        when(tokens.generateRefreshToken(any(), any(), any(), anyLong())).thenReturn("refresh");
    }

    private OAuth2SuccessHandler handler(NewDeviceAlerts alerts) {
        CookieEncryptor cookies = mock(CookieEncryptor.class);
        when(cookies.encrypt(anyString())).thenReturn("enc");
        return new OAuth2SuccessHandler(tokens, sessions, users, cookies, events, new ObjectMapper(), null, null,
                mock(dev.tsk.auth.core.port.AuthStateStore.class), null,
                new dev.tsk.auth.core.util.AuthCookies("_rf", "_sid", "/v1/auth", "/", false, "Strict", null),
                "https://app.example.com", alerts);
    }

    private void signIn(OAuth2SuccessHandler h, String ua) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader("User-Agent", ua);
        req.setRemoteAddr("203.0.113.9");
        Authentication auth = mock(Authentication.class);
        when(auth.getPrincipal()).thenReturn(new DefaultOAuth2User(List.of(), Map.of("userId", "u1", "tskProvider", "google", "tskNewUser", false), "userId"));
        h.onAuthenticationSuccess(req, new MockHttpServletResponse(), auth);
    }

    private static AuthSessionModel previous(String ua) {
        AuthSessionModel s = new AuthSessionModel();
        s.setUserId("u1");
        s.setDeviceInfo(ua);
        return s;
    }

    private List<EventType> published() {
        ArgumentCaptor<AuthEvent> c = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events, atLeastOnce()).publish(c.capture());
        return c.getAllValues().stream().map(AuthEvent::type).toList();
    }

    @Test
    @SuppressWarnings("unchecked")
    void theAccessTokenCarriesTheVerifiedFlagsAndKeepsSidAndRoles() throws Exception {
        user.setEmailVerified(true);
        signIn(handler(null), WIN_CHROME);
        ArgumentCaptor<Map<String, Object>> c = ArgumentCaptor.forClass(Map.class);
        verify(tokens).generateAccessToken(any(), any(), any(), any(), c.capture());
        assertThat(c.getValue()).containsEntry("email_verified", true).containsEntry("phone_number_verified", false)
                .containsKeys("sid", "roles");
    }

    @Test
    void aNewDeviceRaisesTheAlertUnderTheSocialProvider() throws Exception {
        when(sessions.findAllByUserId("u1")).thenReturn(List.of(previous(WIN_CHROME)));
        signIn(handler(new NewDeviceAlerts(events, null, Runnable::run)), IPHONE);
        assertThat(published()).contains(EventType.NEW_DEVICE_LOGIN);
        ArgumentCaptor<AuthEvent> c = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events, atLeastOnce()).publish(c.capture());
        assertThat(c.getAllValues().stream().filter(e -> e.type() == EventType.NEW_DEVICE_LOGIN).findFirst().orElseThrow().provider())
                .isEqualTo("google");
    }

    @Test
    void aKnownDeviceOrAFirstLoginRaisesNoAlert() throws Exception {
        when(sessions.findAllByUserId("u1")).thenReturn(List.of(previous(WIN_CHROME)));
        signIn(handler(new NewDeviceAlerts(events, null, Runnable::run)), WIN_CHROME);
        assertThat(published()).doesNotContain(EventType.NEW_DEVICE_LOGIN);

        events = mock(AuthEventPublisher.class);
        when(sessions.findAllByUserId("u1")).thenReturn(List.of());
        signIn(handler(new NewDeviceAlerts(events, null, Runnable::run)), IPHONE);
        assertThat(published()).doesNotContain(EventType.NEW_DEVICE_LOGIN);
    }

    @Test
    void theHandlerWorksWithoutAlerts() throws Exception {
        signIn(handler(null), IPHONE);
        assertThat(published()).doesNotContain(EventType.NEW_DEVICE_LOGIN);
    }

    @Test
    void bothCookiesFollowTheConfiguredPathsNotARootDefault() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr("203.0.113.9");
        Authentication auth = mock(Authentication.class);
        when(auth.getPrincipal()).thenReturn(new DefaultOAuth2User(List.of(), Map.of("userId", "u1", "tskProvider", "google", "tskNewUser", false), "userId"));
        handler(null).onAuthenticationSuccess(req, response, auth);

        List<String> cookies = response.getHeaders("Set-Cookie");
        assertThat(cookies).anySatisfy(c -> assertThat(c).startsWith("_rf=enc").contains("HttpOnly").contains("Path=/v1/auth;"));
        assertThat(cookies).anySatisfy(c -> assertThat(c).startsWith("_sid=").doesNotContain("HttpOnly").contains("Path=/;"));
    }

    private Map<String, Object> redirectData(boolean newUser) throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr("203.0.113.9");
        Authentication auth = mock(Authentication.class);
        when(auth.getPrincipal()).thenReturn(new DefaultOAuth2User(List.of(),
                Map.of("userId", "u1", "tskProvider", "google", "tskNewUser", newUser), "userId"));
        handler(null).onAuthenticationSuccess(req, response, auth);

        String url = response.getRedirectedUrl();
        assertThat(url).startsWith("https://app.example.com/auth/callback?data=");
        assertThat(url).as("no token, code or cookie value in the URL").doesNotContain("access").doesNotContain("refresh").doesNotContain("enc");
        String data = url.substring(url.indexOf("data=") + 5);
        return new ObjectMapper().readValue(java.util.Base64.getUrlDecoder().decode(data), new com.fasterxml.jackson.core.type.TypeReference<>() {});
    }

    @Test
    void theRedirectCarriesTheSessionIdSoAFrontendOnAnotherHostNeedsNoCookieRead() throws Exception {
        Map<String, Object> data = redirectData(false);

        assertThat(data).containsEntry("userId", "u1");
        assertThat(data.get("sessionId")).isInstanceOf(String.class).asString().isNotBlank();
        assertThat(data).containsKey("expiresIn");
        assertThat(data.keySet()).noneMatch(k -> k.toLowerCase().contains("token"));
    }

    @Test
    void theRedirectSaysWhetherThisLoginCreatedTheAccount() throws Exception {
        assertThat(redirectData(true)).containsEntry("newUser", true);
        assertThat(redirectData(false)).containsEntry("newUser", false);
    }

    // ── the rules a password login meets apply to a social sign-in too ────────

    private MockHttpServletResponse signInWith(OAuth2SuccessHandler h) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader("User-Agent", IPHONE);
        req.addHeader("X-Forwarded-For", "198.51.100.7");
        req.setRemoteAddr("10.0.0.5");
        Authentication auth = mock(Authentication.class);
        when(auth.getPrincipal()).thenReturn(new DefaultOAuth2User(List.of(), Map.of("userId", "u1", "tskProvider", "google", "tskNewUser", false), "userId"));
        MockHttpServletResponse response = new MockHttpServletResponse();
        h.onAuthenticationSuccess(req, response, auth);
        return response;
    }

    @Test
    void aLoginTheSessionCapOrSubscriptionRefusesGetsNoSessionAndNoTokens() throws Exception {
        OAuth2SuccessHandler h = handler(null);
        dev.tsk.auth.core.port.LoginPolicy policy = mock(dev.tsk.auth.core.port.LoginPolicy.class);
        when(policy.blockedReason(any(), eq("google"), any())).thenReturn("Session limit reached for your plan.");
        h.setLoginPolicy(policy);

        MockHttpServletResponse response = signInWith(h);

        assertThat(response.getRedirectedUrl()).startsWith("https://app.example.com/auth/error?reason=login_not_allowed&detail=")
                .contains("Session+limit+reached");
        verify(sessions, never()).create(any());
        verify(tokens, never()).generateAccessToken(any(), any(), any(), any(), any());
        assertThat(response.getHeaders("Set-Cookie")).isEmpty();
    }

    @Test
    void aLoginThePolicyAllowsGoesThroughAsBefore() throws Exception {
        OAuth2SuccessHandler h = handler(null);
        dev.tsk.auth.core.port.LoginPolicy policy = mock(dev.tsk.auth.core.port.LoginPolicy.class);
        when(policy.blockedReason(any(), any(), any())).thenReturn(null);
        h.setLoginPolicy(policy);

        MockHttpServletResponse response = signInWith(h);

        assertThat(response.getRedirectedUrl()).startsWith("https://app.example.com/auth/callback");
        verify(sessions).create(any());
    }

    @Test
    void theSessionAndThePolicyUseTheProxyAwareClientAddressNotTheSocket() throws Exception {
        OAuth2SuccessHandler h = handler(null);
        dev.tsk.auth.core.port.LoginPolicy policy = mock(dev.tsk.auth.core.port.LoginPolicy.class);
        h.setLoginPolicy(policy);
        h.setClientIpResolver((remote, headers) -> headers.apply("X-Forwarded-For").isEmpty() ? remote : "198.51.100.7");

        signInWith(h);

        ArgumentCaptor<AuthSessionModel> session = ArgumentCaptor.forClass(AuthSessionModel.class);
        verify(sessions).create(session.capture());
        assertThat(session.getValue().getIpAddress()).isEqualTo("198.51.100.7");   // not the proxy's 10.0.0.5
        verify(policy).blockedReason(any(), any(), eq("198.51.100.7"));
    }
}
