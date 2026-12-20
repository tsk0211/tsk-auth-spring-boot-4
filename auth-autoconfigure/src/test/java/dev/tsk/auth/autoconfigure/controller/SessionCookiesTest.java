package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.orchestrator.AuthOrchestrator;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.model.AuthTokenPair;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The refresh token lives in the HttpOnly {@code _rf} cookie; the session id (an identifier, not a
 * secret) travels in a separate script-readable {@code _sid} cookie and in the login body.
 */
class SessionCookiesTest {

    private static final String STATE =
            new dev.tsk.auth.core.id.IdAssigner(new dev.tsk.auth.core.id.TskIdGenerator())
                    .generate(dev.tsk.auth.core.model.AuthState.class);

    private AuthOrchestrator orchestrator;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        orchestrator = mock(AuthOrchestrator.class);
        TskSessionsController controller = new TskSessionsController(orchestrator, mock(ClientIpExtractor.class),
                new dev.tsk.auth.core.util.AuthCookies("_rf", "_sid", "/v1/auth", "/", true, "Strict", null));
        mvc = MockMvcBuilders.standaloneSetup(controller).build();
    }

    @Test
    void loginSetsHttpOnlyRefreshCookieAndReadableSessionIdCookieAndBodyId() throws Exception {
        when(orchestrator.submitFactor(eq(STATE), any(), any(), eq("pw"), any(), any(), anyBoolean()))
                .thenReturn(new AuthTokenPair("access", "ENCRYPTED", 300_000, 3_600_000,
                        "U1", "a@b.test", "bob", "USER", List.of("x:y"), "S-1"));

        var result = mvc.perform(post("/sessions/" + STATE + "/factors").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"value\":\"pw\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.status").value("active"))
                .andExpect(jsonPath("$.sessionId").value("S-1"))
                .andReturn();

        assertThat(result.getResponse().getHeader("Location")).isEqualTo("/sessions/S-1");
        List<String> cookies = result.getResponse().getHeaders("Set-Cookie");
        assertThat(cookies).anySatisfy(c -> assertThat(c)
                .startsWith("_rf=ENCRYPTED").contains("HttpOnly").contains("Path=/v1/auth"));
        assertThat(cookies).anySatisfy(c -> assertThat(c)
                .startsWith("_sid=S-1").doesNotContain("HttpOnly").contains("Max-Age=3600").contains("Path=/;"));
        assertThat(cookies.stream().filter(c -> c.startsWith("_sid=")).findFirst().orElseThrow())
                .doesNotContain("ENCRYPTED");
    }

    @Test
    void endingEverySessionClearsBothCookies() throws Exception {
        var result = mvc.perform(delete("/sessions").principal(() -> "u1")).andExpect(status().isOk()).andReturn();

        List<String> cookies = result.getResponse().getHeaders("Set-Cookie");
        assertThat(cookies).anySatisfy(c -> assertThat(c).startsWith("_rf=;").contains("Max-Age=0").contains("Path=/v1/auth"));
        assertThat(cookies).anySatisfy(c -> assertThat(c).startsWith("_sid=;").contains("Max-Age=0").contains("Path=/;"));
    }
}
