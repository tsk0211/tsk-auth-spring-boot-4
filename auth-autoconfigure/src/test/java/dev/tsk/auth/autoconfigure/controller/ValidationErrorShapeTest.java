package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.orchestrator.AuthOrchestrator;
import dev.tsk.auth.autoconfigure.security.AuthenticationExceptionAdvice;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Through real MVC (not a direct method call): an invalid body is a 400 in the shared error shape,
 * and never reaches the orchestrator.
 */
class ValidationErrorShapeTest {

    private AuthOrchestrator orchestrator;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        orchestrator = mock(AuthOrchestrator.class);
        mvc = MockMvcBuilders.standaloneSetup(new TskSessionsController(orchestrator, mock(ClientIpExtractor.class),
                new dev.tsk.auth.core.util.AuthCookies("_rf", "_sid", "/v1/auth", "/", true, "Strict", null)))
                .setControllerAdvice(new AuthenticationExceptionAdvice())
                .build();
    }

    @Test
    void blankIdentifierIs400WithTheFieldMessageAndErrorsMap() throws Exception {
        mvc.perform(post("/sessions").contentType(MediaType.APPLICATION_JSON).content("{\"identifier\":\"  \"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.message").value("identifier is required"))   // single problem -> its own message
                .andExpect(jsonPath("$.errors.identifier").value("identifier is required"));
        verifyNoInteractions(orchestrator);
    }

    @Test
    void severalProblemsGiveTheGenericMessageAndEveryFieldInErrors() throws Exception {
        mvc.perform(post("/sessions").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"identifier\":\" \",\"method\":\"" + "m".repeat(40) + "\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Validation failed"))
                .andExpect(jsonPath("$.errors.identifier").exists())
                .andExpect(jsonPath("$.errors.method").exists());
        verifyNoInteractions(orchestrator);
    }

    @Test
    void oversizedFieldIsRejected() throws Exception {
        String huge = "x".repeat(5000);
        mvc.perform(post("/sessions").contentType(MediaType.APPLICATION_JSON).content("{\"identifier\":\"" + huge + "\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.identifier").value("identifier must be at most 320 characters"));
        verifyNoInteractions(orchestrator);
    }
}
