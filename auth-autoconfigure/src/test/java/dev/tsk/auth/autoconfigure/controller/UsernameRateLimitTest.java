package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Duration;
import java.util.Set;

import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The username check is public, so one client may only ask so often (I8: it is an enumeration oracle). */
class UsernameRateLimitTest {

    private UserStore users;
    private ClientIpExtractor ips;

    @BeforeEach
    void setUp() {
        users = mock(UserStore.class);
        when(users.findExistingUsernames(anyCollection())).thenReturn(Set.of());
        ips = mock(ClientIpExtractor.class);
        when(ips.extract(any())).thenAnswer(inv -> ((jakarta.servlet.http.HttpServletRequest) inv.getArgument(0)).getRemoteAddr());
    }

    private MockMvc mvc(int requests) {
        return MockMvcBuilders.standaloneSetup(
                new TskUsernameController(users, new InMemoryRateLimiter(), ips, requests, Duration.ofMinutes(1))).build();
    }

    private static org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder from(String ip, String name) {
        return get("/usernames/" + name).with(r -> { r.setRemoteAddr(ip); return r; });
    }

    @Test
    void checksWithinTheLimitAnswerAsBefore() throws Exception {
        MockMvc mvc = mvc(3);
        for (int i = 0; i < 3; i++) mvc.perform(from("203.0.113.1", "free_name")).andExpect(status().isNotFound());
    }

    @Test
    void thePastTheLimitIs429WithRetryAfter() throws Exception {
        MockMvc mvc = mvc(3);
        for (int i = 0; i < 3; i++) mvc.perform(from("203.0.113.1", "free_name"));

        mvc.perform(from("203.0.113.1", "free_name"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"))
                .andExpect(jsonPath("$.retryAfterSeconds").isNumber());
    }

    @Test
    void oneClientBeingLimitedDoesNotLimitAnother() throws Exception {
        MockMvc mvc = mvc(2);
        for (int i = 0; i < 3; i++) mvc.perform(from("203.0.113.1", "free_name"));

        mvc.perform(from("203.0.113.1", "free_name")).andExpect(status().isTooManyRequests());
        mvc.perform(from("203.0.113.2", "free_name")).andExpect(status().isNotFound());
    }

    @Test
    void invalidNamesCountToo() throws Exception {
        MockMvc mvc = mvc(2);
        mvc.perform(from("203.0.113.1", "a")).andExpect(status().isUnprocessableEntity());
        mvc.perform(from("203.0.113.1", "b")).andExpect(status().isUnprocessableEntity());

        mvc.perform(from("203.0.113.1", "valid_name")).andExpect(status().isTooManyRequests());
    }

    @Test
    void zeroSwitchesTheLimitOff() throws Exception {
        MockMvc mvc = mvc(0);
        for (int i = 0; i < 50; i++) mvc.perform(from("203.0.113.1", "free_name")).andExpect(status().isNotFound());
    }
}
