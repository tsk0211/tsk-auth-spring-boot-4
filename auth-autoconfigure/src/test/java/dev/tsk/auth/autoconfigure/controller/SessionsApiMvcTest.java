package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.orchestrator.AuthOrchestrator;
import dev.tsk.auth.autoconfigure.security.AuthenticationExceptionAdvice;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.autoconfigure.security.TskAuthDetails;
import dev.tsk.auth.core.model.AuthStepResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import jakarta.servlet.http.Cookie;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The sessions API through real MVC: every outcome has its status, and the cookies move only when they should. */
class SessionsApiMvcTest {

    private static final String LOGIN =
            new dev.tsk.auth.core.id.IdAssigner(new dev.tsk.auth.core.id.TskIdGenerator())
                    .generate(dev.tsk.auth.core.model.AuthState.class);

    private AuthOrchestrator orchestrator;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        orchestrator = mock(AuthOrchestrator.class);
        TskSessionsController controller = new TskSessionsController(orchestrator, mock(ClientIpExtractor.class),
                new dev.tsk.auth.core.util.AuthCookies("_rf", "_sid", "/v1/auth", "/", true, "Strict", null));
        mvc = MockMvcBuilders.standaloneSetup(controller).setControllerAdvice(new AuthenticationExceptionAdvice()).build();
    }

    private static UsernamePasswordAuthenticationToken caller(String userId, String sessionId) {
        UsernamePasswordAuthenticationToken t = new UsernamePasswordAuthenticationToken(userId, null, List.of());
        t.setDetails(new TskAuthDetails(new MockHttpServletRequest(), sessionId));
        return t;
    }

    private static String json(String body) { return body; }

    // ── starting a login ───────────────────────────────────────────────────────

    @Test
    void startingALoginIs201WithItsIdAndTheFirstFactorToSubmit() throws Exception {
        when(orchestrator.identify("alice@x.com", "password")).thenReturn(AuthStepResult.pending(LOGIN, "PASSWORD"));

        mvc.perform(post("/sessions").contentType(MediaType.APPLICATION_JSON)
                        .content(json("{\"identifier\":\"alice@x.com\",\"method\":\"password\"}")))
                .andExpect(status().isCreated())
                .andExpect(header().string("Location", "/sessions/" + LOGIN))
                .andExpect(jsonPath("$.id").value(LOGIN))
                .andExpect(jsonPath("$.status").value("pending"))
                .andExpect(jsonPath("$.next").value("PASSWORD"));
    }

    @Test
    void aMethodTheServerDoesNotOfferIsABadRequest() throws Exception {
        when(orchestrator.identify(anyString(), any())).thenReturn(AuthStepResult.failed("No auth provider available"));
        mvc.perform(post("/sessions").contentType(MediaType.APPLICATION_JSON).content(json("{\"identifier\":\"a@x.com\",\"method\":\"fax\"}")))
                .andExpect(status().isBadRequest());
    }

    // ── submitting factors ─────────────────────────────────────────────────────

    private String submit(String loginId, String body) throws Exception {
        return mvc.perform(post("/sessions/" + loginId + "/factors").contentType(MediaType.APPLICATION_JSON).content(body))
                .andReturn().getResponse().getContentAsString();
    }

    @Test
    void aFinishedExpiredOrUnknownLoginIs410() throws Exception {
        when(orchestrator.submitFactor(eq(LOGIN), any(), any(), any(), any(), any(), anyBoolean())).thenReturn(AuthStepResult.gone());
        mvc.perform(post("/sessions/" + LOGIN + "/factors").contentType(MediaType.APPLICATION_JSON).content(json("{\"value\":\"pw\"}")))
                .andExpect(status().isGone());
        when(orchestrator.loginStatus(LOGIN)).thenReturn(AuthStepResult.gone());
        mvc.perform(get("/sessions/" + LOGIN)).andExpect(status().isGone());
        when(orchestrator.challengeMfa(eq(LOGIN), anyString())).thenReturn(AuthStepResult.gone());
        mvc.perform(post("/sessions/" + LOGIN + "/challenges").contentType(MediaType.APPLICATION_JSON).content(json("{\"factorId\":\"FA1\"}")))
                .andExpect(status().isGone());
    }

    @Test
    void wrongCredentialsAre401WithNoCookies() throws Exception {
        when(orchestrator.submitFactor(eq(LOGIN), any(), any(), any(), any(), any(), anyBoolean()))
                .thenReturn(AuthStepResult.failed("Invalid credentials"));

        var result = mvc.perform(post("/sessions/" + LOGIN + "/factors").contentType(MediaType.APPLICATION_JSON)
                        .content(json("{\"value\":\"nope\"}")))
                .andExpect(status().isUnauthorized()).andReturn();
        assertThat(result.getResponse().getHeaders("Set-Cookie")).isEmpty();
    }

    @Test
    void aSecondFactorIsRequiredIs200WithTheFactorsAndTheChallenge() throws Exception {
        when(orchestrator.submitFactor(eq(LOGIN), any(), any(), any(), any(), any(), anyBoolean()))
                .thenReturn(AuthStepResult.mfaRequired("u1", LOGIN, "TOTP", Map.of(
                        "factorId", "FA1", "factors", List.of(Map.of("id", "FA1", "type", "TOTP")),
                        "challenge", Map.of("hint", "x"))));

        mvc.perform(post("/sessions/" + LOGIN + "/factors").contentType(MediaType.APPLICATION_JSON).content(json("{\"value\":\"pw\"}")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("mfa"))
                .andExpect(jsonPath("$.id").value(LOGIN))
                .andExpect(jsonPath("$.mfaType").value("TOTP"))
                .andExpect(jsonPath("$.factors[0].id").value("FA1"))
                .andExpect(jsonPath("$.challenge.hint").value("x"))
                .andExpect(jsonPath("$.userId").doesNotExist());
    }

    @Test
    void anAsyncStepIs202() throws Exception {
        when(orchestrator.submitFactor(eq(LOGIN), any(), any(), any(), any(), any(), anyBoolean()))
                .thenReturn(AuthStepResult.pending(LOGIN, "Check your inbox"));
        mvc.perform(post("/sessions/" + LOGIN + "/factors").contentType(MediaType.APPLICATION_JSON).content(json("{\"value\":\"x\"}")))
                .andExpect(status().isAccepted()).andExpect(jsonPath("$.status").value("pending"));
    }

    @Test
    void aMalformedLoginIdIsRejectedBeforeItReachesTheStore() throws Exception {
        mvc.perform(post("/sessions/not-a-login-id/factors").contentType(MediaType.APPLICATION_JSON).content(json("{\"value\":\"pw\"}")))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/sessions/not-a-login-id")).andExpect(status().isBadRequest());
        verify(orchestrator, never()).submitFactor(any(), any(), any(), any(), any(), any(), anyBoolean());
    }

    @Test
    void aLongPlainValueIsRefusedButALongJsonAssertionIsPassedThrough() throws Exception {
        mvc.perform(post("/sessions/" + LOGIN + "/factors").contentType(MediaType.APPLICATION_JSON)
                        .content(json("{\"value\":\"" + "p".repeat(300) + "\"}")))
                .andExpect(status().isBadRequest());

        String assertion = "{\\\"id\\\":\\\"" + "a".repeat(2000) + "\\\"}";
        when(orchestrator.submitFactor(eq(LOGIN), any(), any(), any(), any(), any(), anyBoolean()))
                .thenReturn(AuthStepResult.failed("Invalid MFA code"));
        mvc.perform(post("/sessions/" + LOGIN + "/factors").contentType(MediaType.APPLICATION_JSON)
                        .content(json("{\"value\":\"" + assertion + "\"}")))
                .andExpect(status().isUnauthorized());   // reached the orchestrator
    }

    @Test
    void pollingAPendingLoginSaysWhatComesNext() throws Exception {
        when(orchestrator.loginStatus(LOGIN)).thenReturn(AuthStepResult.pending(LOGIN, "PASSWORD"));
        mvc.perform(get("/sessions/" + LOGIN)).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("pending")).andExpect(jsonPath("$.next").value("PASSWORD"));
        when(orchestrator.loginStatus(LOGIN)).thenReturn(AuthStepResult.mfaRequired(null, LOGIN, "EMAIL"));
        mvc.perform(get("/sessions/" + LOGIN)).andExpect(status().isOk()).andExpect(jsonPath("$.status").value("mfa"));
    }

    // ── refresh ────────────────────────────────────────────────────────────────

    @Test
    void refreshNeedsTheCookie() throws Exception {
        mvc.perform(post("/sessions/SE1/tokens")).andExpect(status().isUnauthorized());
        verify(orchestrator, never()).refresh(any(), any(), any());
    }

    @Test
    void aSessionIdThatIsNotTheCookiesIsForbiddenAndTouchesNothing() throws Exception {
        when(orchestrator.refresh(eq("ENC"), any(), eq("SEother"))).thenReturn(AuthOrchestrator.RefreshResult.mismatch());

        var result = mvc.perform(post("/sessions/SEother/tokens").cookie(new Cookie("_rf", "ENC")))
                .andExpect(status().isForbidden()).andReturn();
        assertThat(result.getResponse().getHeaders("Set-Cookie")).as("the real cookie is left alone").isEmpty();
    }

    @Test
    void aGoodRefreshRotatesTheCookiesAndAnInvalidOneClearsThem() throws Exception {
        when(orchestrator.refresh(eq("ENC"), any(), eq("SE1"))).thenReturn(
                AuthOrchestrator.RefreshResult.ok("ACCESS", "NEWENC", 300_000, 3_600_000, "SE1"));
        var ok = mvc.perform(post("/sessions/SE1/tokens").cookie(new Cookie("_rf", "ENC")))
                .andExpect(status().isOk()).andExpect(jsonPath("$.accessToken").value("ACCESS"))
                .andExpect(jsonPath("$.sessionId").value("SE1")).andReturn();
        assertThat(ok.getResponse().getHeaders("Set-Cookie")).anySatisfy(c -> assertThat(c).startsWith("_rf=NEWENC"));

        when(orchestrator.refresh(eq("BAD"), any(), eq("SE1"))).thenReturn(AuthOrchestrator.RefreshResult.invalid("expired"));
        var bad = mvc.perform(post("/sessions/SE1/tokens").cookie(new Cookie("_rf", "BAD")))
                .andExpect(status().isUnauthorized()).andReturn();
        assertThat(bad.getResponse().getHeaders("Set-Cookie")).anySatisfy(c -> assertThat(c).startsWith("_rf=;").contains("Max-Age=0"));
    }

    // ── my sessions ────────────────────────────────────────────────────────────

    @Test
    void theListMarksTheCurrentSessionFromTheTokenNotFromAParameter() throws Exception {
        when(orchestrator.listSessions("u1", "SE2")).thenReturn(List.of());
        mvc.perform(get("/sessions").principal(caller("u1", "SE2"))).andExpect(status().isOk());
        verify(orchestrator).listSessions("u1", "SE2");
    }

    @Test
    void everyManagementRouteNeedsACaller() throws Exception {
        mvc.perform(get("/sessions")).andExpect(status().isUnauthorized());
        mvc.perform(delete("/sessions/SE1")).andExpect(status().isUnauthorized());
        mvc.perform(delete("/sessions")).andExpect(status().isUnauthorized());
    }

    @Test
    void endingThisDeviceClearsTheCookiesButEndingAnotherDoesNot() throws Exception {
        when(orchestrator.logoutSession("SE2", "u1")).thenReturn(true);
        when(orchestrator.logoutSession("SE9", "u1")).thenReturn(true);

        var self = mvc.perform(delete("/sessions/SE2").principal(caller("u1", "SE2"))).andExpect(status().isOk()).andReturn();
        assertThat(self.getResponse().getHeaders("Set-Cookie")).anySatisfy(c -> assertThat(c).startsWith("_rf=;"));

        var other = mvc.perform(delete("/sessions/SE9").principal(caller("u1", "SE2"))).andExpect(status().isOk()).andReturn();
        assertThat(other.getResponse().getHeaders("Set-Cookie")).isEmpty();
    }

    @Test
    void aMissingOrForeignSessionIsAnIndistinguishable404() throws Exception {
        when(orchestrator.logoutSession("SEnone", "u1")).thenReturn(false);
        when(orchestrator.logoutSession("SEbob", "u1")).thenThrow(new SecurityException("not yours"));
        mvc.perform(delete("/sessions/SEnone").principal(caller("u1", "SE2"))).andExpect(status().isNotFound());
        mvc.perform(delete("/sessions/SEbob").principal(caller("u1", "SE2"))).andExpect(status().isNotFound());
    }

    @Test
    void withoutExcludeEverySessionEndsAndTheCookiesGo() throws Exception {
        var result = mvc.perform(delete("/sessions").principal(caller("u1", "SE2"))).andExpect(status().isOk()).andReturn();
        verify(orchestrator).logoutAll("u1");
        assertThat(result.getResponse().getHeaders("Set-Cookie")).anySatisfy(c -> assertThat(c).startsWith("_rf=;"));
    }

    @Test
    void excludeKeepsOneSessionAndLeavesTheCookies() throws Exception {
        var current = mvc.perform(delete("/sessions").param("exclude", "current").principal(caller("u1", "SE2")))
                .andExpect(status().isOk()).andReturn();
        verify(orchestrator).logoutOtherSessions("u1", "SE2");
        assertThat(current.getResponse().getHeaders("Set-Cookie")).isEmpty();

        mvc.perform(delete("/sessions").param("exclude", "SE7").principal(caller("u1", "SE2"))).andExpect(status().isOk());
        verify(orchestrator).logoutOtherSessions("u1", "SE7");
        verify(orchestrator, never()).logoutAll(any());
    }

    @Test
    void excludeCurrentWithATokenThatHasNoSessionIsABadRequest() throws Exception {
        mvc.perform(delete("/sessions").param("exclude", "current").principal(caller("u1", null)))
                .andExpect(status().isBadRequest());
        verify(orchestrator, never()).logoutOtherSessions(any(), any());
    }
}
