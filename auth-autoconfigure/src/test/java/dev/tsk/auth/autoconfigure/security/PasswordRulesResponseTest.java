package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.autoconfigure.controller.RegistrationApi;
import dev.tsk.auth.core.password.PasswordPolicyException;
import dev.tsk.auth.core.password.PasswordViolation;
import jakarta.validation.Valid;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** A broken password rule reaches the client as a 400 with a code per rule, from the DTO check or from a service. */
class PasswordRulesResponseTest {

    @RestController
    static class Endpoints {
        @PostMapping("/register") String register(@Valid @RequestBody RegistrationApi.RegisterRequest req) { return "ok"; }
        @PostMapping("/service") String service() {
            throw new PasswordPolicyException(List.of(
                    new PasswordViolation(PasswordViolation.CONTAINS_IDENTITY, "Password must not contain your email or username")));
        }
    }

    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.standaloneSetup(new Endpoints()).setControllerAdvice(new AuthenticationExceptionAdvice()).build();
    }

    @Test
    void commonPasswordInTheBodyGivesItsCode() throws Exception {
        mvc.perform(post("/register").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"a@x.com\",\"password\":\"Password123\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.message").value("This password is too common"))
                .andExpect(jsonPath("$.errors.password").value("This password is too common"))
                .andExpect(jsonPath("$.violations[0].code").value(PasswordViolation.TOO_COMMON));
    }

    @Test
    void otherFieldErrorsHaveNoViolations() throws Exception {
        mvc.perform(post("/register").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"\",\"password\":\"Blue-Kettle-42\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.email").exists())
                .andExpect(jsonPath("$.violations").doesNotExist());
    }

    @Test
    void policyExceptionFromAServiceIsA400() throws Exception {
        mvc.perform(post("/service"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Password must not contain your email or username"))
                .andExpect(jsonPath("$.errors.password").exists())
                .andExpect(jsonPath("$.violations[0].code").value(PasswordViolation.CONTAINS_IDENTITY));
    }
}
