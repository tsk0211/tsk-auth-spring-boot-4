package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.autoconfigure.registration.RegistrationService;
import dev.tsk.auth.autoconfigure.security.AuthenticationExceptionAdvice;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.security.Principal;
import java.util.Optional;
import java.util.Set;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Through real MVC: the account routes, the ownership rule on every one of them (issue I6), registration as a
 * POST that creates, and the username check's three answers.
 */
class AccountGroupMvcTest {

    private final Principal alice = () -> "u1";

    private UserStore users;
    private CredentialStore credentials;
    private RegistrationService registration;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        users = mock(UserStore.class);
        credentials = mock(CredentialStore.class);
        registration = mock(RegistrationService.class);
        mvc = MockMvcBuilders.standaloneSetup(
                        new TskAccountController(users, credentials, mock(AuthorizationResolver.class),
                                new dev.tsk.auth.core.util.AuthCookies("_rf", "_sid", "/v1/auth", "/", true, "Strict", null), new dev.tsk.auth.core.account.SignInMethods(null, null)),
                        new TskRegistrationController(registration),
                        new TskUsernameController(users, new dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter(),
                                mock(dev.tsk.auth.autoconfigure.security.ClientIpExtractor.class), 0, java.time.Duration.ofMinutes(1)))
                .setControllerAdvice(new AuthenticationExceptionAdvice())
                .build();
    }

    private MockHttpServletRequestBuilder json(MockHttpServletRequestBuilder b, String body) {
        return b.contentType(MediaType.APPLICATION_JSON).content(body);
    }

    // ── ownership (I6) ─────────────────────────────────────────────────────────

    @Test
    void everyAccountRouteRefusesAnotherAccountsId() throws Exception {
        String other = "/accounts/someone-else";
        mvc.perform(get(other).principal(alice)).andExpect(status().isForbidden());
        mvc.perform(json(patch(other).principal(alice), "{\"phone\":\"123\"}")).andExpect(status().isForbidden());
        mvc.perform(delete(other).principal(alice)).andExpect(status().isForbidden());
        mvc.perform(json(put(other + "/password").principal(alice),
                "{\"currentPassword\":\"old\",\"newPassword\":\"new-password-1\"}")).andExpect(status().isForbidden());
        mvc.perform(json(put(other + "/pin").principal(alice), "{\"newPin\":\"1234\"}")).andExpect(status().isForbidden());
        mvc.perform(json(post(other + "/credentials").principal(alice), "{\"password\":\"new-password-1\"}"))
                .andExpect(status().isForbidden());
        mvc.perform(get(other + "/credentials").principal(alice)).andExpect(status().isForbidden());

        verifyNoInteractions(credentials);
        org.mockito.Mockito.verify(users, org.mockito.Mockito.never()).save(any());
    }

    @Test
    void withNoCallerEveryAccountRouteIs401() throws Exception {
        mvc.perform(get("/accounts/u1")).andExpect(status().isUnauthorized());
        mvc.perform(delete("/accounts/u1")).andExpect(status().isUnauthorized());
        mvc.perform(get("/accounts/u1/credentials")).andExpect(status().isUnauthorized());
    }

    @Test
    void theOwnerSeesTheirProfileAndANonexistentOneIs404() throws Exception {
        BaseUser u = new BaseUser();
        u.setId("u1");
        u.setEmail("u1@x.com");
        when(users.findById("u1")).thenReturn(Optional.of(u));
        AuthorizationResolver authz = mock(AuthorizationResolver.class);
        when(authz.effectiveRole(any())).thenReturn("USER");
        MockMvc owner = MockMvcBuilders.standaloneSetup(new TskAccountController(users, credentials, authz,
                new dev.tsk.auth.core.util.AuthCookies("_rf", "_sid", "/v1/auth", "/", true, "Strict", null), new dev.tsk.auth.core.account.SignInMethods(null, null))).build();

        owner.perform(get("/accounts/u1").principal(alice))
                .andExpect(status().isOk()).andExpect(jsonPath("$.id").value("u1")).andExpect(jsonPath("$.email").value("u1@x.com"));
        when(users.findById("u1")).thenReturn(Optional.empty());
        owner.perform(get("/accounts/u1").principal(alice)).andExpect(status().isNotFound());
    }

    // ── registration ───────────────────────────────────────────────────────────

    @Test
    void registrationIsAPostOnTheCollectionAndAnswersCreatedWithALocation() throws Exception {
        BaseUser made = new BaseUser();
        made.setId("US123");
        made.setEmail("new@x.com");
        when(registration.register(anyString(), any(), anyString(), any(), any())).thenReturn(made);

        mvc.perform(json(post("/accounts"), "{\"email\":\"new@x.com\",\"password\":\"a-long-password\"}"))
                .andExpect(status().isCreated())
                .andExpect(header().string("Location", "http://localhost/accounts/US123"))
                .andExpect(jsonPath("$.userId").value("US123"));
    }

    @Test
    void registrationConflictsAndBadInputKeepTheirStatuses() throws Exception {
        when(registration.register(anyString(), any(), anyString(), any(), any()))
                .thenThrow(new RegistrationService.RegistrationException("Email already registered"));
        mvc.perform(json(post("/accounts"), "{\"email\":\"dup@x.com\",\"password\":\"a-long-password\"}"))
                .andExpect(status().isConflict());
        mvc.perform(json(post("/accounts"), "{}")).andExpect(status().isBadRequest());
    }

    // ── usernames ──────────────────────────────────────────────────────────────

    @Test
    void aTakenUsernameIs200WithSuggestionsAFreeOneIs404AndABadOneIs422() throws Exception {
        when(users.findExistingUsernames(any())).thenReturn(Set.of("taken"));
        mvc.perform(get("/usernames/taken"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("taken"))
                .andExpect(jsonPath("$.suggestions").isArray());

        when(users.findExistingUsernames(any())).thenReturn(Set.of());
        mvc.perform(get("/usernames/free_name")).andExpect(status().isNotFound());

        mvc.perform(get("/usernames/no")).andExpect(status().isUnprocessableEntity());
        mvc.perform(get("/usernames/has%20space")).andExpect(status().isUnprocessableEntity());
    }

    @Test
    void usernamesWithDotsAreRoutedWholeNotTreatedAsAnExtension() throws Exception {
        when(users.findExistingUsernames(any())).thenReturn(Set.of("jo.smith"));
        mvc.perform(get("/usernames/jo.smith")).andExpect(status().isOk()).andExpect(jsonPath("$.username").value("jo.smith"));
    }
}
