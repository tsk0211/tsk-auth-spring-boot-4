package dev.tsk.auth.notifications.controller;

import dev.tsk.auth.core.model.AuthNotification;
import dev.tsk.auth.core.port.NotificationPort;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.security.Principal;
import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The notification collection as a resource: filters instead of extra paths, PATCH instead of verbs. */
class NotificationApiMvcTest {

    private final Principal alice = () -> "alice";
    private NotificationPort port;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        port = mock(NotificationPort.class);
        mvc = MockMvcBuilders.standaloneSetup(new TskNotificationController(port)).build();
    }

    @Test
    void theCollectionIsMineAndPlatformAnnouncementsAreAFilterOnIt() throws Exception {
        when(port.getUserNotifications(eq("alice"), any(), anyInt(), anyInt())).thenReturn(List.of());
        when(port.countUnread("alice")).thenReturn(3L);
        when(port.getPlatformNotifications(anyInt(), anyInt())).thenReturn(List.of());

        mvc.perform(get("/notifications").principal(alice).param("limit", "500"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.unreadCount").value(3))
                .andExpect(jsonPath("$.limit").value(100));          // clamped
        verify(port).getUserNotifications("alice", null, 100, 0);

        mvc.perform(get("/notifications").principal(alice).param("scope", "platform"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.unreadCount").doesNotExist());
        verify(port).getPlatformNotifications(20, 0);

        mvc.perform(get("/notifications").principal(alice).param("scope", "galaxy")).andExpect(status().isBadRequest());
    }

    @Test
    void oneNotificationIsMarkedReadByPatchingIt() throws Exception {
        when(port.markAsRead("n1", "alice")).thenReturn(true);
        when(port.markAsRead("n2", "alice")).thenReturn(false);

        mvc.perform(patch("/notifications/n1").principal(alice).contentType(MediaType.APPLICATION_JSON).content("{\"read\":true}"))
                .andExpect(status().isOk());
        mvc.perform(patch("/notifications/n2").principal(alice).contentType(MediaType.APPLICATION_JSON).content("{\"read\":true}"))
                .andExpect(status().isNotFound());                    // missing or someone else's: the same answer
    }

    @Test
    void aNotificationCannotBeMadeUnreadAndTheBodyIsRequired() throws Exception {
        mvc.perform(patch("/notifications/n1").principal(alice).contentType(MediaType.APPLICATION_JSON).content("{\"read\":false}"))
                .andExpect(status().isUnprocessableEntity());
        verify(port, never()).markAsRead(anyString(), anyString());
    }

    @Test
    void everyUnreadOneIsMarkedReadByPatchingTheFilteredCollection() throws Exception {
        when(port.markAllAsRead("alice")).thenReturn(4);

        mvc.perform(patch("/notifications").param("state", "unread").principal(alice)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"read\":true}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.count").value(4));

        mvc.perform(patch("/notifications").param("state", "all").principal(alice)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"read\":true}"))
                .andExpect(status().isBadRequest());
        verify(port).markAllAsRead("alice");
    }

    @Test
    void everyRouteNeedsACaller() throws Exception {
        mvc.perform(get("/notifications")).andExpect(status().isUnauthorized());
        mvc.perform(patch("/notifications/n1").contentType(MediaType.APPLICATION_JSON).content("{\"read\":true}"))
                .andExpect(status().isUnauthorized());
        mvc.perform(patch("/notifications").param("state", "unread").contentType(MediaType.APPLICATION_JSON).content("{\"read\":true}"))
                .andExpect(status().isUnauthorized());
    }
}
