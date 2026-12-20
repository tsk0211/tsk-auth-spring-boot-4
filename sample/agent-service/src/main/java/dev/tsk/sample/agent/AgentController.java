package dev.tsk.sample.agent;

import dev.tsk.auth.spring.authorize.Authorize;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;

/**
 * The agents API. Every protected method carries one {@code @Authorize} annotation, and that is the whole
 * access-control code in this class.
 *
 * <ul>
 *   <li>{@code @Authorize("agent:create")}: no {@code resourceParam}, so this is a <b>global</b> check.</li>
 *   <li>{@code @Authorize(value = "agent:read", resourceParam = "id")}: the engine checks the permission on the
 *       agent whose id is the value of the method parameter named {@code id}.</li>
 * </ul>
 *
 * Rules worth remembering: the annotation goes on the <b>class method</b> (not on an interface), calls from another
 * method of the same class are not checked, and the parameter name must match {@code resourceParam}.
 */
@RestController
@RequestMapping("/api/agents")
public class AgentController {

    private final AgentService service;

    public AgentController(AgentService service) {
        this.service = service;
    }

    @PostMapping
    @Authorize("agent:create")
    public ResponseEntity<AgentView> create(@Valid @RequestBody CreateAgentRequest request, Authentication auth) {
        Agent agent = service.create(auth.getName(), request.name(), request.prompt());
        return ResponseEntity.status(HttpStatus.CREATED).body(AgentView.of(agent));
    }

    /** Not annotated: a list cannot be guarded by one annotation. The service returns what the caller may see. */
    @GetMapping
    public List<AgentView> list(Authentication auth) {
        return service.listVisibleTo(auth.getName()).stream().map(AgentView::of).toList();
    }

    @GetMapping("/{id}")
    @Authorize(value = "agent:read", resourceParam = "id")
    public AgentView get(@PathVariable String id) {
        return AgentView.of(service.get(id));
    }

    @PutMapping("/{id}")
    @Authorize(value = "agent:update", resourceParam = "id")
    public AgentView update(@PathVariable String id, @Valid @RequestBody UpdateAgentRequest request) {
        return AgentView.of(service.update(id, request.name(), request.prompt()));
    }

    @DeleteMapping("/{id}")
    @Authorize(value = "agent:delete", resourceParam = "id")
    public ResponseEntity<Void> delete(@PathVariable String id) {
        service.delete(id);
        return ResponseEntity.noContent().build();
    }

    /** Only the owner role holds {@code agent:share}, so only the owner can share. Recipients cannot re-share. */
    @PostMapping("/{id}/share")
    @Authorize(value = "agent:share", resourceParam = "id")
    public AgentService.Share share(@PathVariable String id, @Valid @RequestBody ShareRequest request, Authentication auth) {
        String role = request.role() == null || request.role().isBlank() ? AgentRoles.VIEWER : request.role();
        return service.share(id, auth.getName(), request.userId(), role);
    }

    @PostMapping("/{id}/unshare")
    @Authorize(value = "agent:share", resourceParam = "id")
    public UnshareResult unshare(@PathVariable String id, @Valid @RequestBody UnshareRequest request) {
        return new UnshareResult(request.userId(), service.unshare(id, request.userId()));
    }

    @GetMapping("/{id}/access")
    @Authorize(value = "agent:share", resourceParam = "id")
    public List<AgentService.AccessEntry> access(@PathVariable String id) {
        return service.access(id);
    }

    public record CreateAgentRequest(
            @NotBlank @Size(min = 3, max = 80) String name,
            @Size(max = 4000) String prompt) { }

    public record UpdateAgentRequest(
            @Size(min = 3, max = 80) String name,
            @Size(max = 4000) String prompt) { }

    public record ShareRequest(@NotBlank String userId, String role) { }

    public record UnshareRequest(@NotBlank String userId) { }

    public record UnshareResult(String userId, int removed) { }

    public record AgentView(String id, String name, String prompt, String ownerId, Instant createdAt, Instant updatedAt) {
        static AgentView of(Agent a) {
            return new AgentView(a.getId(), a.getName(), a.getPrompt(), a.getOwnerId(), a.getCreatedAt(), a.getUpdatedAt());
        }
    }
}
