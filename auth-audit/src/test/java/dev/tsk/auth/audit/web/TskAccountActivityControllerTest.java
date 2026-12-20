package dev.tsk.auth.audit.web;

import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuditEventStore.AuditQuery;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** A person's own activity: only theirs, and what others did to them without saying who or from where. */
class TskAccountActivityControllerTest {

    private AuditEventStore store;
    private TskAccountActivityController controller;
    private final UsernamePasswordAuthenticationToken me = new UsernamePasswordAuthenticationToken("U1", null, List.of());

    @BeforeEach
    void setUp() {
        store = mock(AuditEventStore.class);
        controller = new TskAccountActivityController(store);
    }

    private static AuditEntry entry(String id, String actor, String action) {
        return new AuditEntry(id, Instant.parse("2026-10-07T10:00:00Z"), "ACTION", "INFO", "U1", null, "203.0.113.9", "Chrome", true,
                Map.of("secret", "x"), actor, "USER", action, null, null, null, "SUCCESS", "req-1", "s1", List.of());
    }

    @Test
    void someoneElsesAccountIsA403AndTheStoreIsNotAsked() {
        ResponseEntity<?> resp = controller.activity("U2", null, null, 0, 20, me);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        verify(store, never()).find(any());
    }

    @Test
    void notSignedInIsA401() {
        assertThat(controller.activity("U1", null, null, 0, 20, null).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void anApiKeyCannotReadItsOwnersActivity() {
        UsernamePasswordAuthenticationToken key = new UsernamePasswordAuthenticationToken("U1", null, List.of(new SimpleGrantedAuthority("SCOPE_data:read")));

        assertThat(controller.activity("U1", null, null, 0, 20, key).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void theQueryAsksForEverythingInvolvingThePerson_pagedAndCapped() {
        when(store.find(any())).thenReturn(new PageResult<>(List.of(), 0, 20, 0));

        controller.activity("U1", "2026-04-01T00:00:00Z", "2026-10-01T00:00:00Z", -2, 100_000, me);

        ArgumentCaptor<AuditQuery> q = ArgumentCaptor.forClass(AuditQuery.class);
        verify(store).find(q.capture());
        assertThat(q.getValue().involving()).isEqualTo("U1");
        assertThat(q.getValue().from()).isEqualTo(Instant.parse("2026-04-01T00:00:00Z"));
        assertThat(q.getValue().page()).isZero();
        assertThat(q.getValue().size()).isEqualTo(TskAccountActivityController.MAX_PAGE_SIZE);
    }

    @Test
    void whatThePersonDidShowsWhereFromAndWhatOthersDidDoesNot() {
        when(store.find(any())).thenReturn(new PageResult<>(List.of(entry("a", "U1", "user.login"), entry("b", "ADMIN9", "user.suspend")), 0, 20, 2));

        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) controller.activity("U1", null, null, 0, 20, me).getBody();

        @SuppressWarnings("unchecked") List<Map<String, Object>> items = (List<Map<String, Object>>) body.get("items");
        assertThat(items.get(0)).containsEntry("doneBy", "you").containsEntry("ipAddress", "203.0.113.9").containsEntry("device", "Chrome");
        assertThat(items.get(1)).containsEntry("doneBy", "someone else").doesNotContainKeys("ipAddress", "device", "actorId", "metadata", "requestId");
        assertThat(items.get(1).toString()).doesNotContain("ADMIN9").doesNotContain("secret");
    }

    @Test
    void aBadDateIsA400() {
        assertThat(controller.activity("U1", "last month", null, 0, 20, me).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    }
}
