package dev.tsk.auth.notifications.store;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.model.AuthNotification;
import dev.tsk.auth.notifications.entity.JpaAuthNotification;
import dev.tsk.auth.notifications.repository.JpaNotificationRepository;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.domain.PageRequest;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Reading, paging and marking notifications, and how their metadata survives the trip to the table and back. */
class JpaNotificationReadsTest {

    private final JpaNotificationRepository repo = mock(JpaNotificationRepository.class);
    private final JpaNotificationStore store = new JpaNotificationStore(repo, new ObjectMapper());

    private static JpaAuthNotification row(String id, String userId, String metadata) {
        JpaAuthNotification e = new JpaAuthNotification();
        e.setId(id);
        e.setEventId("ev-" + id);
        e.setUserId(userId);
        e.setEventType("LOGIN_SUCCESS");
        e.setMessage("New sign-in");
        e.setSeverity("INFO");
        e.setCreatedAt(Instant.EPOCH);
        e.setMetadata(metadata);
        return e;
    }

    @Test
    void aNewNotificationGetsAnIdATimeAndItsMetadataAsJson() {
        store.setIds(IdAssigner.withDefaults());
        AuthNotification n = new AuthNotification();
        n.setUserId("u1");
        n.setEventType("LOGIN_SUCCESS");
        n.setMetadata(Map.of("ip", "1.2.3.4"));
        store.store(n);

        ArgumentCaptor<JpaAuthNotification> saved = ArgumentCaptor.forClass(JpaAuthNotification.class);
        verify(repo).save(saved.capture());
        assertThat(saved.getValue().getId()).isNotBlank();
        assertThat(saved.getValue().getCreatedAt()).isNotNull();
        assertThat(saved.getValue().getMetadata()).isEqualTo("{\"ip\":\"1.2.3.4\"}");
        verify(repo, never()).existsByEventId(any());
    }

    @Test
    void aUsersListIsPagedAndOptionallyFilteredByReadState() {
        when(repo.findByUserId("u1", PageRequest.of(2, 10))).thenReturn(List.of(row("n1", "u1", "{\"ip\":\"1.2.3.4\"}")));
        when(repo.findByUserIdAndRead("u1", false, PageRequest.of(0, 1))).thenReturn(List.of(row("n2", "u1", "not json")));

        List<AuthNotification> all = store.getUserNotifications("u1", null, 10, 25);
        assertThat(all).singleElement().satisfies(n -> {
            assertThat(n.getMetadata()).containsEntry("ip", "1.2.3.4");
            assertThat(n.getSeverity()).isEqualTo("INFO");
            assertThat(n.getEventId()).isEqualTo("ev-n1");
        });
        assertThat(store.getUserNotifications("u1", false, 0, 0)).singleElement()
                .satisfies(n -> assertThat(n.getMetadata()).as("unreadable metadata is dropped").isNullOrEmpty());
    }

    @Test
    void platformNotificationsHaveNoUser() {
        when(repo.findPlatformNotifications(PageRequest.of(0, 5))).thenReturn(List.of(row("p1", null, null)));
        assertThat(store.getPlatformNotifications(5, 0)).singleElement().satisfies(n -> assertThat(n.getUserId()).isNull());
    }

    @Test
    void onlyTheOwnerMarksANotificationRead() {
        JpaAuthNotification mine = row("n1", "u1", null);
        when(repo.findById("n1")).thenReturn(Optional.of(mine));
        assertThat(store.markAsRead("n1", "u2")).isFalse();
        assertThat(mine.isRead()).isFalse();
        assertThat(store.markAsRead("n1", "u1")).isTrue();
        assertThat(mine.isRead()).isTrue();
        assertThat(store.markAsRead("missing", "u1")).isFalse();

        when(repo.markAllReadByUserId("u1")).thenReturn(3);
        when(repo.countByUserIdAndReadFalse("u1")).thenReturn(7L);
        assertThat(store.markAllAsRead("u1")).isEqualTo(3);
        assertThat(store.countUnread("u1")).isEqualTo(7);
    }
}
