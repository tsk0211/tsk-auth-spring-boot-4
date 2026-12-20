package dev.tsk.auth.audit;

import dev.tsk.auth.core.audit.AuditCaller;
import dev.tsk.auth.core.audit.AuditTrail;
import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuditEventStore.AuditQuery;
import dev.tsk.auth.audit.Audited;
import dev.tsk.auth.spring.authorize.Authorize;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

/** Which endpoint calls reach the audit trail, and what they record: the rules of {@code @Audited}. */
class AuditInterceptorTest {

    /** An application's controller (outside the library's package prefix used below). */
    @RestController
    @RequestMapping("/workspaces")
    static class WorkspaceController {
        private final AuditTrail audit;
        WorkspaceController(AuditTrail audit) { this.audit = audit; }

        @PutMapping("/{id}")
        @Authorize("workspace:rename")
        @Audited(action = "workspace.rename", subjectType = "workspace", subject = "id", scope = "id")
        public ResponseEntity<?> rename(@PathVariable("id") String id) { return ResponseEntity.ok().build(); }

        @PostMapping("/{id}/archive")
        @Authorize("workspace:archive")
        public ResponseEntity<?> archive(@PathVariable("id") String id) { return ResponseEntity.ok().build(); }

        @GetMapping("/{id}")
        @Authorize("workspace:read")
        public ResponseEntity<?> read(@PathVariable("id") String id) { return ResponseEntity.ok().build(); }

        @GetMapping("/{id}/export")
        @Authorize("workspace:read") @Audited
        public ResponseEntity<?> exportIt(@PathVariable("id") String id) { return ResponseEntity.ok().build(); }

        @PostMapping("/{id}/mark-read")
        @Authorize("workspace:read") @Audited(enabled = false)
        public ResponseEntity<?> markRead(@PathVariable("id") String id) { return ResponseEntity.ok().build(); }

        @PostMapping("/open")
        public ResponseEntity<?> notSecured() { return ResponseEntity.ok().build(); }

        @DeleteMapping("/{id}")
        @Authorize("workspace:delete")
        public ResponseEntity<?> remove(@PathVariable("id") String id) { return ResponseEntity.status(500).build(); }

        @PutMapping("/{id}/details")
        @Authorize("workspace:rename") @Audited
        public ResponseEntity<?> renameWithDiff(@PathVariable("id") String id) {
            audit.record("workspace.rename").subject("workspace", id).scope(id).change("name", "Old", "New").commit();
            return ResponseEntity.ok().build();
        }

        @PostMapping("/{id}/forbidden")
        @Authorize("workspace:rename")
        public ResponseEntity<?> forbidden(@PathVariable("id") String id) { return ResponseEntity.status(403).build(); }
    }

    /** The library's own controller: records dedicated events, so the call is not recorded twice. */
    @RestController
    @RequestMapping("/library")
    static class LibraryController {
        @PostMapping("/thing")
        @Authorize("identity:user-delete")
        public ResponseEntity<?> thing() { return ResponseEntity.ok().build(); }
    }

    private final List<AuditEntry> written = Collections.synchronizedList(new ArrayList<>());
    private AsyncAuditWriter writer;
    private MockMvc mvc;

    private void build(AuditInterceptor.Mode mode) {
        AuditEventStore store = new AuditEventStore() {
            @Override public void record(AuditEntry e) { written.add(e); }
            @Override public PageResult<AuditEntry> find(AuditQuery q) { return new PageResult<>(written, 0, 50, written.size()); }
            @Override public List<AuditEntry> findAfter(AuditQuery q, Instant t, String id, int limit) { return List.of(); }
        };
        writer = new AsyncAuditWriter(() -> store, false, false, 10, 10, 5, 0);   // synchronous, so the result is there at once
        AuditCaller.Source caller = () -> new AuditCaller("U1", "USER", "203.0.113.9", "Chrome", "req-12345678", "sess-1");
        QueuedAuditTrail trail = new QueuedAuditTrail(writer, caller);
        AuditInterceptor interceptor = new AuditInterceptor(writer, caller, mode, "dev.tsk.auth.audit.AuditInterceptorTest$Library");
        mvc = MockMvcBuilders.standaloneSetup(new WorkspaceController(trail), new LibraryController()).addInterceptors(interceptor).build();
    }

    @BeforeEach
    void setUp() {
        build(AuditInterceptor.Mode.SECURED_MUTATING);
    }

    @AfterEach
    void tearDown() {
        writer.destroy();
    }

    @Test
    void anAnnotatedEndpointRecordsWhoWhenWhatTheThingAndTheOutcome() throws Exception {
        mvc.perform(put("/workspaces/W7"));

        assertThat(written).hasSize(1);
        AuditEntry e = written.get(0);
        assertThat(e.type()).isEqualTo("ACTION");
        assertThat(e.action()).isEqualTo("workspace.rename");
        assertThat(e.actorId()).isEqualTo("U1");
        assertThat(e.subjectType()).isEqualTo("workspace");
        assertThat(e.subjectId()).isEqualTo("W7");
        assertThat(e.scopeId()).isEqualTo("W7");
        assertThat(e.outcome()).isEqualTo("SUCCESS");
        assertThat(e.ipAddress()).isEqualTo("203.0.113.9");
        assertThat(e.requestId()).isEqualTo("req-12345678");
        assertThat(e.occurredAt()).isNotNull();
        assertThat(e.metadata()).containsEntry("method", "PUT").containsEntry("path", "/workspaces/{id}").containsEntry("status", "200");
    }

    @Test
    void aSecuredEndpointThatChangesSomethingIsRecordedWithoutAnyAnnotation() throws Exception {
        mvc.perform(post("/workspaces/W7/archive"));

        assertThat(written).hasSize(1);
        assertThat(written.get(0).action()).isEqualTo("POST /workspaces/{id}/archive");
    }

    @Test
    void aSecuredReadIsNotRecordedUnlessAnnotated() throws Exception {
        mvc.perform(get("/workspaces/W7"));
        assertThat(written).isEmpty();

        mvc.perform(get("/workspaces/W7/export"));
        assertThat(written).hasSize(1);
        assertThat(written.get(0).action()).isEqualTo("GET /workspaces/{id}/export");
    }

    @Test
    void enabledFalseKeepsASecuredMutatingEndpointOutOfTheTrail() throws Exception {
        mvc.perform(post("/workspaces/W7/mark-read"));

        assertThat(written).isEmpty();
    }

    @Test
    void anEndpointWithoutAuthorizeOrAuditedIsNotRecorded() throws Exception {
        mvc.perform(post("/workspaces/open"));

        assertThat(written).isEmpty();
    }

    @Test
    void aFailureIsRecordedAsFailed() throws Exception {
        mvc.perform(delete("/workspaces/W7"));

        assertThat(written).hasSize(1);
        assertThat(written.get(0).outcome()).isEqualTo("FAILED");
        assertThat(written.get(0).success()).isFalse();
        assertThat(written.get(0).metadata()).containsEntry("status", "500");
    }

    @Test
    void aRefusalIsLeftToAccessDeniedWhichAlreadyRecordsTheReason() throws Exception {
        mvc.perform(post("/workspaces/W7/forbidden"));

        assertThat(written).isEmpty();
    }

    @Test
    void theLibrarysOwnControllersAreNotRecordedTwice() throws Exception {
        mvc.perform(post("/library/thing"));

        assertThat(written).isEmpty();
    }

    @Test
    void anEntryTheCodeRecordedItselfReplacesTheAutomaticOne() throws Exception {
        mvc.perform(put("/workspaces/W7/details"));

        assertThat(written).hasSize(1);
        assertThat(written.get(0).action()).isEqualTo("workspace.rename");
        assertThat(written.get(0).changes()).hasSize(1);
        assertThat(written.get(0).changes().get(0).from()).isEqualTo("Old");
    }

    @Test
    void annotatedModeRecordsOnlyWhatIsAnnotated() throws Exception {
        writer.destroy();
        written.clear();
        build(AuditInterceptor.Mode.ANNOTATED);

        mvc.perform(post("/workspaces/W7/archive"));
        assertThat(written).isEmpty();
        mvc.perform(put("/workspaces/W7"));
        assertThat(written).hasSize(1);
    }

    @Test
    void noneModeRecordsNothing() throws Exception {
        writer.destroy();
        written.clear();
        build(AuditInterceptor.Mode.NONE);

        mvc.perform(put("/workspaces/W7"));

        assertThat(written).isEmpty();
    }

    @Test
    void theClientIsToldTheRequestIdItsAuditEntriesCarry() throws Exception {
        String header = mvc.perform(put("/workspaces/W7")).andReturn().getResponse().getHeader("X-Request-Id");

        assertThat(header).isEqualTo("req-12345678");
        assertThat(written.get(0).requestId()).isEqualTo(header);
    }

    @Test
    void theModeIsReadFromTheSetting() {
        assertThat(AuditInterceptor.Mode.parse(null)).isEqualTo(AuditInterceptor.Mode.SECURED_MUTATING);
        assertThat(AuditInterceptor.Mode.parse("secured-mutating")).isEqualTo(AuditInterceptor.Mode.SECURED_MUTATING);
        assertThat(AuditInterceptor.Mode.parse("ANNOTATED")).isEqualTo(AuditInterceptor.Mode.ANNOTATED);
        assertThat(AuditInterceptor.Mode.parse("none")).isEqualTo(AuditInterceptor.Mode.NONE);
        assertThat(AuditInterceptor.Mode.parse("off")).isEqualTo(AuditInterceptor.Mode.NONE);
    }
}
