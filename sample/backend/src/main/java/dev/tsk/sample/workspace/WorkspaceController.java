package dev.tsk.sample.workspace;

import dev.tsk.auth.core.audit.AuditTrail;
import dev.tsk.auth.audit.Audited;
import dev.tsk.auth.spring.authorize.Authorize;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * SAMPLE ONLY: what an application's own endpoints look like once it wants an audit trail. Workspaces live in memory; the point
 * is the auditing, which takes one annotation or one line per endpoint:
 *
 * <ul>
 *   <li>{@link #create}: nothing at all. It is secured ({@code @Authorize}) and changes something, so the library records
 *       it ("POST /app/workspaces", who, when, outcome).</li>
 *   <li>{@link #rename}: {@code @Audited} names the action and the workspace, and the code adds <i>from what to what</i>,
 *       which only the code knows.</li>
 *   <li>{@link #addMember} and {@link #removeMember}: recorded by hand, in the workspace's scope, so "who removed this
 *       person from the workspace, and when" has an answer.</li>
 *   <li>{@link #get}: a read, not recorded unless asked ({@code @Audited}).</li>
 * </ul>
 */
@RestController
@RequestMapping("/app/workspaces")
public class WorkspaceController {

    private final Map<String, String> names = new ConcurrentHashMap<>();
    private final Map<String, Set<String>> members = new ConcurrentHashMap<>();
    private final AuditTrail audit;

    public WorkspaceController(AuditTrail audit) {
        this.audit = audit;
    }

    public record NameRequest(String name) { }

    public record MemberRequest(String userId) { }

    @PostMapping
    @Authorize("data:write")
    public ResponseEntity<?> create(@RequestBody NameRequest request) {
        String id = "ws-" + UUID.randomUUID().toString().substring(0, 8);
        names.put(id, request.name());
        members.put(id, ConcurrentHashMap.newKeySet());
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("id", id, "name", request.name()));
    }

    @PutMapping("/{id}")
    @Authorize("data:write")
    @Audited(action = "workspace.rename", subjectType = "workspace", subject = "id", scope = "id")
    public ResponseEntity<?> rename(@PathVariable("id") String id, @RequestBody NameRequest request) {
        String old = names.replace(id, request.name());
        if (old == null) return ResponseEntity.notFound().build();
        audit.record("workspace.rename").subject("workspace", id).scope(id).change("name", old, request.name()).commit();
        return ResponseEntity.ok(Map.of("id", id, "name", request.name()));
    }

    @PostMapping("/{id}/members")
    @Authorize("data:write")
    public ResponseEntity<?> addMember(@PathVariable("id") String id, @RequestBody MemberRequest request) {
        Set<String> set = members.get(id);
        if (set == null) return ResponseEntity.notFound().build();
        if (set.add(request.userId())) {
            audit.record("workspace.member.add").subject("user", request.userId()).scope(id).change("member", null, request.userId()).commit();
        }
        return ResponseEntity.ok(Map.of("id", id, "members", set));
    }

    @DeleteMapping("/{id}/members/{userId}")
    @Authorize("data:write")
    public ResponseEntity<?> removeMember(@PathVariable("id") String id, @PathVariable("userId") String userId) {
        Set<String> set = members.get(id);
        if (set == null) return ResponseEntity.notFound().build();
        if (set.remove(userId)) {
            audit.record("workspace.member.remove").subject("user", userId).scope(id).change("member", userId, null).commit();
        }
        return ResponseEntity.ok(Map.of("id", id, "members", set));
    }

    @GetMapping("/{id}")
    @Authorize("data:read")
    public ResponseEntity<?> get(@PathVariable("id") String id) {
        String name = names.get(id);
        return name == null ? ResponseEntity.notFound().build() : ResponseEntity.ok(Map.of("id", id, "name", name, "members", members.get(id)));
    }
}
