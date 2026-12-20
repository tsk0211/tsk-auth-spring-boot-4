package dev.tsk.auth.mailer;

import dev.tsk.auth.mailer.template.TskEmailTemplateAdminController;
import dev.tsk.auth.mailer.template.EmailTemplateAdminApi;
import dev.tsk.auth.mailer.template.EmailTemplateAdminService;
import dev.tsk.auth.mailer.template.EmailTemplateAdminService.Preview;
import dev.tsk.auth.mailer.template.EmailTemplateAdminService.Result;
import dev.tsk.auth.mailer.template.EmailTemplateAdminService.Status;
import dev.tsk.auth.spring.authorize.Authorize;
import dev.tsk.email.template.RenderedEmail;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.RequestMapping;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class EmailTemplateAdminControllerTest {

    private static final String BASE = "/admin/email/templates";
    private final EmailTemplateAdminService service = mock(EmailTemplateAdminService.class);
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.standaloneSetup(new TskEmailTemplateAdminController(service)).build();
    }

    private static MockHttpServletRequestBuilder asOwner(MockHttpServletRequestBuilder b) {
        return b.principal(new UsernamePasswordAuthenticationToken("owner", "n/a", List.of()));
    }

    @Test
    void everyEndpointRequiresOwnership() {
        // The security chain only guarantees identity:user-read for /v1/auth/admin/**; ownership is this annotation.
        int checked = 0;
        for (Method m : TskEmailTemplateAdminController.class.getDeclaredMethods()) {
            if (!java.lang.reflect.Modifier.isPublic(m.getModifiers())) continue;
            Authorize a = m.getAnnotation(Authorize.class);
            assertThat(a).as(m.getName() + " must be OWNER-only").isNotNull();
            assertThat(a.value()).as(m.getName()).isEqualTo("system:ownership");
            checked++;
        }
        assertThat(checked).isEqualTo(9);
        assertThat(EmailTemplateAdminApi.class.getAnnotation(RequestMapping.class).value()).containsExactly(BASE);
    }

    @Test
    void savingADraftPassesTheActorAndTheContent() throws Exception {
        when(service.saveDraft(any(), any(), any(), any(), any())).thenReturn(Result.ok(null));
        mvc.perform(asOwner(put(BASE + "/VERIFY_EMAIL/draft")).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subject\":\"S\",\"html\":\"<p>h</p>\",\"text\":\"t\"}"))
                .andExpect(status().isOk());
        verify(service).saveDraft("VERIFY_EMAIL", "S", "<p>h</p>", "t", "owner");
    }

    @Test
    void invalidContentIsA422WithTheProblemsListed() throws Exception {
        when(service.saveDraft(any(), any(), any(), any(), any()))
                .thenReturn(new Result(Status.INVALID, null, List.of("HTML body must contain {{link}}")));
        mvc.perform(asOwner(put(BASE + "/VERIFY_EMAIL/draft")).contentType(MediaType.APPLICATION_JSON).content("{\"subject\":\"S\",\"html\":\"x\"}"))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(jsonPath("$.error").value("invalid_template"))
                .andExpect(jsonPath("$.problems[0]").value("HTML body must contain {{link}}"));
    }

    @Test
    void anEmptyBodyIsABadRequest() throws Exception {
        mvc.perform(asOwner(put(BASE + "/VERIFY_EMAIL/draft")).contentType(MediaType.APPLICATION_JSON)).andExpect(status().isBadRequest());
    }

    @Test
    void unknownMessagesAre404() throws Exception {
        when(service.detail("NOPE")).thenReturn(java.util.Optional.empty());
        mvc.perform(asOwner(get(BASE + "/NOPE"))).andExpect(status().isNotFound()).andExpect(jsonPath("$.error").value("unknown_template"));
        when(service.publish(eq("NOPE"), any(), any())).thenReturn(Result.of(Status.UNKNOWN_TEMPLATE));
        mvc.perform(asOwner(put(BASE + "/NOPE/published"))).andExpect(status().isNotFound());
    }

    @Test
    void publishTakesAnOptionalVersionForRollback() throws Exception {
        when(service.publish(any(), any(), any())).thenReturn(Result.ok(null));
        mvc.perform(asOwner(put(BASE + "/VERIFY_EMAIL/published"))).andExpect(status().isOk());
        verify(service).publish("VERIFY_EMAIL", null, "owner");
        mvc.perform(asOwner(put(BASE + "/VERIFY_EMAIL/published")).contentType(MediaType.APPLICATION_JSON).content("{\"version\":3}"))
                .andExpect(status().isOk());
        verify(service).publish("VERIFY_EMAIL", 3, "owner");
    }

    @Test
    void previewReturnsTheRenderedMessage() throws Exception {
        when(service.preview(any(), any(), any(), any())).thenReturn(new Preview(Status.OK, new RenderedEmail("Subj", "<p>h</p>", "text"), List.of()));
        mvc.perform(asOwner(post(BASE + "/VERIFY_EMAIL/previews")).contentType(MediaType.APPLICATION_JSON).content("{\"subject\":\"S\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.subject").value("Subj")).andExpect(jsonPath("$.html").value("<p>h</p>"));
        when(service.preview(any(), any(), any(), any())).thenReturn(new Preview(Status.INVALID, null, List.of("bad")));
        mvc.perform(asOwner(post(BASE + "/VERIFY_EMAIL/previews"))).andExpect(status().isUnprocessableEntity());
        when(service.preview(any(), any(), any(), any())).thenReturn(new Preview(Status.NOT_FOUND, null, List.of()));
        mvc.perform(asOwner(post(BASE + "/VERIFY_EMAIL/previews"))).andExpect(status().isNotFound());
    }

    @Test
    void testSendIsRateLimited() throws Exception {
        when(service.sendTest(any(), any())).thenReturn(Result.of(Status.RATE_LIMITED));
        mvc.perform(asOwner(post(BASE + "/VERIFY_EMAIL/tests"))).andExpect(status().is(429));
    }

    @Test
    void revertAndDiscardMapToTheService() throws Exception {
        when(service.revertToBuiltIn(any(), any())).thenReturn(Result.ok(null));
        when(service.deleteDraft(any(), any())).thenReturn(Result.of(Status.NOT_FOUND));
        mvc.perform(asOwner(delete(BASE + "/VERIFY_EMAIL/published"))).andExpect(status().isOk());
        mvc.perform(asOwner(delete(BASE + "/VERIFY_EMAIL/draft"))).andExpect(status().isNotFound());
        verify(service).revertToBuiltIn("VERIFY_EMAIL", "owner");
    }

    @Test
    void listAndSchemaReturnWhatTheServiceKnows() throws Exception {
        when(service.overview()).thenReturn(List.of(Map.of("key", "VERIFY_EMAIL")));
        when(service.schemas()).thenReturn(MailTemplates.allSchemas().subList(0, 1));
        mvc.perform(asOwner(get(BASE))).andExpect(status().isOk()).andExpect(jsonPath("$[0].key").value("VERIFY_EMAIL"));
        mvc.perform(asOwner(get(BASE + "/schema"))).andExpect(status().isOk()).andExpect(jsonPath("$[0].key").value("VERIFY_EMAIL"))
                .andExpect(jsonPath("$[0].fields").isArray());
    }
}
