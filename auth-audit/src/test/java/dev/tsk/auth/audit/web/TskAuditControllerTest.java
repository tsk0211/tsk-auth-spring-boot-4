package dev.tsk.auth.audit.web;

import dev.tsk.auth.audit.web.TskAuditController;
import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TskAuditControllerTest {

    private AuditEventStore store;
    private AuthEventPublisher events;
    private TskAuditController controller;
    private final UsernamePasswordAuthenticationToken admin = new UsernamePasswordAuthenticationToken("U9", null, List.of());

    @BeforeEach
    void setUp() {
        store = mock(AuditEventStore.class);
        events = mock(AuthEventPublisher.class);
        when(store.find(any())).thenReturn(new PageResult<>(List.of(), 0, 50, 0));
        controller = new TskAuditController(store, events);
    }

    @Test
    void filtersAreParsedCappedAndPassedOn() {
        ResponseEntity<?> resp = controller.list("role_assigned", " U1 ", null, null, null, null, null, null, "2026-10-07T00:00:00Z", "2026-10-08T00:00:00Z", -3, 100_000, admin);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        ArgumentCaptor<AuditEventStore.AuditQuery> q = ArgumentCaptor.forClass(AuditEventStore.AuditQuery.class);
        verify(store).find(q.capture());
        assertThat(q.getValue().type()).isEqualTo("ROLE_ASSIGNED");
        assertThat(q.getValue().userId()).isEqualTo("U1");
        assertThat(q.getValue().from()).isEqualTo(Instant.parse("2026-10-07T00:00:00Z"));
        assertThat(q.getValue().page()).isZero();
        assertThat(q.getValue().size()).isEqualTo(TskAuditController.MAX_PAGE_SIZE);
    }

    @Test
    void aBadDateOrTypeIsA400AndTheStoreIsNotAsked() {
        assertThat(controller.list(null, null, null, null, null, null, null, null, "yesterday", null, 0, 10, admin).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(controller.list("NOT_AN_EVENT", null, null, null, null, null, null, null, null, null, 0, 10, admin).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        verify(store, never()).find(any());
    }

    @Test
    void readingTheTrailIsItselfAudited() {
        controller.list("LOGIN_FAILURE", "U1", null, null, null, null, null, null, null, null, 0, 10, admin);

        ArgumentCaptor<AuthEvent> e = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events).publish(e.capture());
        assertThat(e.getValue().type()).isEqualTo(EventType.AUDIT_VIEWED);
        assertThat(e.getValue().userId()).isEqualTo("U9");
        assertThat(e.getValue().metadata()).containsEntry("type", "LOGIN_FAILURE").containsEntry("userId", "U1");
    }

    @Test
    void theBodyCarriesTheEntriesAndThePagingNumbers() {
        AuditEventStore.AuditEntry entry = new AuditEventStore.AuditEntry("a1", Instant.parse("2026-10-07T10:00:00Z"), "USER_DELETED",
                "CRITICAL", "U2", "ADMIN", "203.0.113.9", "Chrome", true, Map.of("by", "U9"));
        when(store.find(any())).thenReturn(new PageResult<>(List.of(entry), 0, 50, 1));

        ResponseEntity<?> resp = controller.list(null, null, null, null, null, null, null, null, null, null, 0, 50, admin);

        @SuppressWarnings("unchecked") Map<String, Object> body = (Map<String, Object>) resp.getBody();
        assertThat(body).containsEntry("total", 1L).containsEntry("page", 0).containsEntry("size", 50);
        assertThat((List<Object>) body.get("items")).containsExactly(entry);
    }
}
