package dev.tsk.auth.mailer;

import dev.tsk.auth.mailer.invitation.TskInvitationController;
import dev.tsk.auth.mailer.invitation.InvitationApi;
import dev.tsk.auth.mailer.invitation.InvitationService;
import dev.tsk.auth.mailer.invitation.InvitationService.AcceptOutcome;
import dev.tsk.auth.mailer.invitation.InvitationService.InviteException;
import dev.tsk.auth.spring.authorize.Authorize;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.lang.reflect.Method;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class InvitationControllerTest {

    private final InvitationService service = mock(InvitationService.class);
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.standaloneSetup(new TskInvitationController(service)).build();
    }

    private static final String JSON = MediaType.APPLICATION_JSON_VALUE;

    @Test
    void creatingAnInvitationNeedsTheCreateUserPermissionAndAcceptingIsPublic() throws Exception {
        Method invite = TskInvitationController.class.getMethod("invite", InvitationApi.InviteRequest.class, org.springframework.security.core.Authentication.class);
        assertThat(invite.getAnnotation(Authorize.class).value()).isEqualTo("identity:user-create");
        Method accept = TskInvitationController.class.getMethod("accept", InvitationApi.AcceptRequest.class, jakarta.servlet.http.HttpServletRequest.class);
        assertThat(accept.getAnnotation(Authorize.class)).isNull();
    }

    @Test
    void theOwnerGetsTheLinkOnce() throws Exception {
        when(service.invite("p@example.com", "Pat", "owner")).thenReturn(new InvitationService.Created(
                "u1", "p@example.com", "https://app.test/auth/accept-invitation?token=T", Instant.parse("2026-10-06T10:00:00Z"), true));
        mvc.perform(post("/admin/invitations").principal(new UsernamePasswordAuthenticationToken("owner", "n/a", List.of()))
                        .contentType(JSON).content("{\"email\":\"p@example.com\",\"name\":\"Pat\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.invitationLink").value("https://app.test/auth/accept-invitation?token=T"))
                .andExpect(jsonPath("$.codeEmailed").value(true))
                .andExpect(jsonPath("$.userId").value("u1"));
    }

    @Test
    void badAndTakenAddressesAreRefused() throws Exception {
        when(service.invite(eq("taken@example.com"), any(), any())).thenThrow(inviteException("EMAIL_TAKEN"));
        when(service.invite(eq("bad"), any(), any())).thenThrow(inviteException("INVALID_EMAIL"));
        mvc.perform(post("/admin/invitations").contentType(JSON).content("{\"email\":\"taken@example.com\"}"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("email_unavailable"));
        mvc.perform(post("/admin/invitations").contentType(JSON).content("{\"email\":\"bad\"}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_email"));
        mvc.perform(post("/admin/invitations").contentType(JSON).content("{}")).andExpect(status().isBadRequest());
        mvc.perform(post("/admin/invitations").contentType(JSON)).andExpect(status().isBadRequest());
    }

    private static InviteException inviteException(String problem) throws Exception {
        var ctor = InviteException.class.getDeclaredConstructor(InvitationService.InviteProblem.class);
        ctor.setAccessible(true);
        return ctor.newInstance(InvitationService.InviteProblem.valueOf(problem));
    }

    @Test
    void acceptingMapsEveryOutcome() throws Exception {
        when(service.accept(any(), any(), any(), any())).thenReturn(AcceptOutcome.ACCEPTED, AcceptOutcome.INVALID,
                AcceptOutcome.EXPIRED, AcceptOutcome.WEAK_PASSWORD);
        String body = "{\"token\":\"T\",\"code\":\"K7M3QD\",\"password\":\"correct horse\"}";
        mvc.perform(post("/invitations/confirmations").contentType(JSON).content(body))
                .andExpect(status().isOk()).andExpect(jsonPath("$.accepted").value(true));
        mvc.perform(post("/invitations/confirmations").contentType(JSON).content(body))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_invitation"));
        mvc.perform(post("/invitations/confirmations").contentType(JSON).content(body))
                .andExpect(status().isGone()).andExpect(jsonPath("$.error").value("invitation_expired"));
        mvc.perform(post("/invitations/confirmations").contentType(JSON).content(body))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("weak_password"));
    }

    @Test
    void malformedAcceptRequestsNeverReachTheService() throws Exception {
        mvc.perform(post("/invitations/confirmations").contentType(JSON)).andExpect(status().isBadRequest());
        mvc.perform(post("/invitations/confirmations").contentType(JSON).content("{\"code\":\"K7M3QD\"}")).andExpect(status().isBadRequest());
        mvc.perform(post("/invitations/confirmations").contentType(JSON).content("{\"token\":\"" + "x".repeat(300) + "\"}")).andExpect(status().isBadRequest());
        mvc.perform(post("/invitations/confirmations").contentType(JSON).content("{\"token\":\"T\",\"code\":\"" + "A".repeat(30) + "\"}")).andExpect(status().isBadRequest());
        verify(service, never()).accept(any(), any(), any(), any());
    }

    @Test
    void acceptingIsPostOnly() throws Exception {
        mvc.perform(get("/invitations/confirmations?token=T")).andExpect(status().isMethodNotAllowed());
    }
}
