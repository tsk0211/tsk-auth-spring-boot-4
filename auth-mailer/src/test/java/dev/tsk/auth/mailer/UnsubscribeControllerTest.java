package dev.tsk.auth.mailer;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.mailer.unsubscribe.TskOptOutController;
import dev.tsk.auth.mailer.unsubscribe.UnsubscribeService;
import dev.tsk.auth.mailer.unsubscribe.UnsubscribeTokens;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class UnsubscribeControllerTest {

    private final Fixtures.MutableClock clock = new Fixtures.MutableClock(Instant.parse("2026-10-02T10:00:00Z"));
    private final Fixtures.MemoryPreferenceStore prefs = new Fixtures.MemoryPreferenceStore();
    private final UnsubscribeTokens tokens = new UnsubscribeTokens(Fixtures.KEY, clock);
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        BaseUser alice = Fixtures.user("u1", "alice@example.com", "Alice", true);
        UnsubscribeService service = new UnsubscribeService(tokens, prefs, Fixtures.userStore(alice), clock);
        mvc = MockMvcBuilders.standaloneSetup(new TskOptOutController(service)).build();
    }

    @Test
    void theFrontendPageCanPostTheToken() throws Exception {
        String t = tokens.create("u1", Duration.ofDays(30));
        mvc.perform(post("/notifications/optouts").contentType(MediaType.APPLICATION_JSON).content("{\"token\":\"" + t + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.unsubscribed").value(true))
                .andExpect(jsonPath("$.level").value("CRITICAL"))
                .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.containsString("critical security alerts only")));
        assertThat(prefs.findByUserId("u1").orElseThrow().getEmailMinSeverity()).isEqualTo(EventSeverity.CRITICAL);
    }

    @Test
    void aMailClientsOneClickPostWorks() throws Exception {
        String t = tokens.create("u1", Duration.ofDays(30));
        mvc.perform(post("/notifications/optouts?token=" + t).contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .content("List-Unsubscribe=One-Click"))
                .andExpect(status().isOk());
        assertThat(prefs.findByUserId("u1")).isPresent();
    }

    @Test
    void repeatingItIsHarmless() throws Exception {
        String t = tokens.create("u1", Duration.ofDays(30));
        for (int i = 0; i < 2; i++) {
            mvc.perform(post("/notifications/optouts").contentType(MediaType.APPLICATION_JSON).content("{\"token\":\"" + t + "\"}"))
                    .andExpect(status().isOk());
        }
    }

    @Test
    void badTokensChangeNothing() throws Exception {
        String expired = tokens.create("u1", Duration.ofSeconds(1));
        clock.advance(Duration.ofMinutes(1));
        String forGhost = tokens.create("ghost", Duration.ofDays(1));
        for (String bad : new String[]{"garbage", expired, forGhost, ""}) {
            mvc.perform(post("/notifications/optouts").contentType(MediaType.APPLICATION_JSON).content("{\"token\":\"" + bad + "\"}"))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_token"));
        }
        mvc.perform(post("/notifications/optouts").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/notifications/optouts").contentType(MediaType.APPLICATION_FORM_URLENCODED))
                .andExpect(status().isBadRequest());
        assertThat(prefs.map).isEmpty();
    }

    @Test
    void getIsNotAllowedSoLinkPrefetchersCannotUnsubscribeAnyone() throws Exception {
        String t = tokens.create("u1", Duration.ofDays(30));
        mvc.perform(get("/notifications/optouts?token=" + t)).andExpect(status().isMethodNotAllowed());
        assertThat(prefs.map).isEmpty();
    }
}
