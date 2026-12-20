package dev.tsk.auth.autoconfigure.security;

import static org.assertj.core.api.Assertions.assertThat;
import dev.tsk.auth.spring.authorize.PermissionDeniedException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasLength;
import static org.hamcrest.Matchers.matchesPattern;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AuthorizationExceptionAdviceTest {

    @RestController
    static class Boom {
        @GetMapping("/denied")        String denied()  { throw new PermissionDeniedException("identity:role-assign", "NO_ROLE_PERMISSION"); }
        @GetMapping("/explicit")      String explicit(){ throw new PermissionDeniedException("project:read", "EXPLICIT_DENY"); }
        @GetMapping("/plain")         String plain()   { throw new AccessDeniedException("Authorization context could not be resolved"); }
    }

    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.standaloneSetup(new Boom()).setControllerAdvice(new AuthorizationExceptionAdvice()).build();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("user-42", null, AuthorityUtils.NO_AUTHORITIES));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void deniedPermissionGivesStableCodePermissionAndRequestId() throws Exception {
        mvc.perform(get("/denied"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.code").value("ACCESS_DENIED"))
                .andExpect(jsonPath("$.permission").value("identity:role-assign"))
                .andExpect(jsonPath("$.message").value("You do not have permission to perform this action."))
                .andExpect(jsonPath("$.requestId").exists())
                .andExpect(header().exists("X-Request-Id"));
    }

    @Test
    void theEnginesReasonCodeIsNeverReturned() throws Exception {
        mvc.perform(get("/denied")).andExpect(content().string(not(containsString("NO_ROLE_PERMISSION"))));
        mvc.perform(get("/explicit")).andExpect(content().string(not(containsString("EXPLICIT_DENY"))));
    }

    @Test
    void aDenialThatIsNotAPermissionCheckHasNoPermissionField() throws Exception {
        mvc.perform(get("/plain"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("ACCESS_DENIED"))
                .andExpect(jsonPath("$.permission").doesNotExist());
    }

    @Test
    void aWellFormedIncomingRequestIdIsReusedAndEchoed() throws Exception {
        mvc.perform(get("/denied").header("X-Request-Id", "trace-123.abc_X"))
                .andExpect(jsonPath("$.requestId").value("trace-123.abc_X"))
                .andExpect(header().string("X-Request-Id", "trace-123.abc_X"));
    }

    @Test
    void aMalformedIncomingRequestIdIsReplacedNotEchoed() throws Exception {
        mvc.perform(get("/denied").header("X-Request-Id", "bad id\twith <script>"))
                .andExpect(jsonPath("$.requestId", matchesPattern("rq[0-9a-z]{41}")));
        mvc.perform(get("/denied").header("X-Request-Id", "x".repeat(65)))
                .andExpect(jsonPath("$.requestId", hasLength(43)));
    }

    @Test
    void noPrincipalIs401NotAnInformationFreeForbidden() throws Exception {
        SecurityContextHolder.clearContext();
        mvc.perform(get("/denied"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("AUTHENTICATION_REQUIRED"))
                .andExpect(jsonPath("$.permission").doesNotExist())
                .andExpect(jsonPath("$.requestId").exists());
    }

    @Test
    void anAnonymousPrincipalIsAlso401() throws Exception {
        SecurityContextHolder.getContext().setAuthentication(new AnonymousAuthenticationToken(
                "key", "anonymousUser", List.of(new org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_ANONYMOUS"))));
        mvc.perform(get("/denied")).andExpect(status().isUnauthorized());
    }

    // ── the audit trail ───────────────────────────────────────────────────────

    @Test
    void aDeniedRequestIsAuditedWithTheEnginesReasonThatTheClientIsNeverTold() throws Exception {
        dev.tsk.auth.core.port.AuthEventPublisher events = org.mockito.Mockito.mock(dev.tsk.auth.core.port.AuthEventPublisher.class);
        AuthorizationExceptionAdvice advice = new AuthorizationExceptionAdvice();
        advice.setEventPublisher(events);
        MockMvc audited = MockMvcBuilders.standaloneSetup(new Boom()).setControllerAdvice(advice).build();

        audited.perform(get("/denied")).andExpect(status().isForbidden());

        org.mockito.ArgumentCaptor<dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent> e =
                org.mockito.ArgumentCaptor.forClass(dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent.class);
        org.mockito.Mockito.verify(events).publish(e.capture());
        assertThat(e.getValue().type()).isEqualTo(dev.tsk.auth.core.port.AuthEventPublisher.EventType.ACCESS_DENIED);
        assertThat(e.getValue().success()).isFalse();
        assertThat(e.getValue().userId()).isEqualTo("user-42");
        assertThat(e.getValue().metadata()).containsEntry("permission", "identity:role-assign")
                .containsEntry("reason", "NO_ROLE_PERMISSION").containsEntry("path", "/denied").containsKey("requestId");
    }

    @Test
    void anAnonymousRequestIsA401AndNotAnAccessDeniedEvent() throws Exception {
        SecurityContextHolder.clearContext();
        dev.tsk.auth.core.port.AuthEventPublisher events = org.mockito.Mockito.mock(dev.tsk.auth.core.port.AuthEventPublisher.class);
        AuthorizationExceptionAdvice advice = new AuthorizationExceptionAdvice();
        advice.setEventPublisher(events);
        MockMvc audited = MockMvcBuilders.standaloneSetup(new Boom()).setControllerAdvice(advice).build();

        audited.perform(get("/denied")).andExpect(status().isUnauthorized());

        org.mockito.Mockito.verifyNoInteractions(events);
    }
}
