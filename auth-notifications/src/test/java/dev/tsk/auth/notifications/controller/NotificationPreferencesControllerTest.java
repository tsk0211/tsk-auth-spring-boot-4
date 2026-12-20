package dev.tsk.auth.notifications.controller;

import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.model.NotificationPreference;
import dev.tsk.auth.core.notify.EmailAlertPolicy;
import dev.tsk.auth.core.port.NotificationPort;
import dev.tsk.auth.core.port.NotificationPreferenceStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import java.security.Principal;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class NotificationPreferencesControllerTest {

    private final Map<String, NotificationPreference> prefs = new HashMap<>();
    private MockMvc mvc;
    private final Principal alice = () -> "alice";

    @BeforeEach
    void setUp() {
        NotificationPreferenceStore store = new NotificationPreferenceStore() {
            @Override public Optional<NotificationPreference> findByUserId(String id) { return Optional.ofNullable(prefs.get(id)); }
            @Override public NotificationPreference save(NotificationPreference p) { prefs.put(p.getUserId(), p); return p; }
            @Override public void deleteByUserId(String id) { prefs.remove(id); }
        };
        mvc = MockMvcBuilders.standaloneSetup(new TskNotificationController(
                mock(NotificationPort.class), store, new EmailAlertPolicy(store, EventSeverity.MEDIUM))).build();
    }

    @Test
    void getShowsTheDefaultAndTheCriticalNotice() throws Exception {
        mvc.perform(get("/notifications/preferences").principal(alice))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.emailMinSeverity").value("MEDIUM"))
                .andExpect(jsonPath("$.usingDefault").value(true))
                .andExpect(jsonPath("$.options[0]").value("LOW"))
                .andExpect(jsonPath("$.criticalAlwaysEmailed").value(true))
                .andExpect(jsonPath("$.notice").value(TskNotificationController.CRITICAL_NOTICE));
    }

    @Test
    void putSavesTheUsersOwnChoiceOnly() throws Exception {
        mvc.perform(put("/notifications/preferences").principal(alice).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"emailMinSeverity\":\"critical\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.emailMinSeverity").value("CRITICAL"))
                .andExpect(jsonPath("$.usingDefault").value(false))
                .andExpect(jsonPath("$.criticalAlwaysEmailed").value(true));
        assertEquals(EventSeverity.CRITICAL, prefs.get("alice").getEmailMinSeverity());
        assertTrue(!prefs.containsKey("bob"));
    }

    @Test
    void thereIsNoWayToTurnCriticalOffOrPickAnInvalidLevel() throws Exception {
        for (String body : List.of("{\"emailMinSeverity\":\"NONE\"}", "{\"emailMinSeverity\":\"OFF\"}",
                "{\"emailMinSeverity\":\"ZERO\"}", "{\"emailMinSeverity\":\"\"}", "{}")) {
            mvc.perform(put("/notifications/preferences").principal(alice).contentType(MediaType.APPLICATION_JSON).content(body))
                    .andExpect(status().isBadRequest());
        }
        assertTrue(prefs.isEmpty());
    }

    @Test
    void deleteGoesBackToTheDefault() throws Exception {
        mvc.perform(put("/notifications/preferences").principal(alice).contentType(MediaType.APPLICATION_JSON)
                .content("{\"emailMinSeverity\":\"LOW\"}"));
        mvc.perform(delete("/notifications/preferences").principal(alice))
                .andExpect(status().isOk()).andExpect(jsonPath("$.usingDefault").value(true))
                .andExpect(jsonPath("$.emailMinSeverity").value("MEDIUM"));
        assertTrue(prefs.isEmpty());
    }

    @Test
    void withoutAStoreThePreferencesEndpointsAre503NotAnError() throws Exception {
        MockMvc bare = MockMvcBuilders.standaloneSetup(new TskNotificationController(mock(NotificationPort.class))).build();
        bare.perform(get("/notifications/preferences").principal(alice)).andExpect(status().isServiceUnavailable());
    }
}
