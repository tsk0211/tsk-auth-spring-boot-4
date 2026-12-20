package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * Admin user-management API. Coarse access to the whole path is enforced by the security chain via the
 * {@code identity:user-read} GLOBAL-scope permission; the mutating routes add their own {@code @Authorize} checks.
 *
 * <pre>
 *   GET    /admin/users                              paged list (?page=&amp;size=&amp;q=)
 *   GET    /admin/metadata                           assignable roles + known permissions
 *   POST   /admin/roles                              define a new role + its permission bundle
 *   POST   /admin/users/{id}/relationships           grant a role, optionally scoped to a resource
 *   DELETE /admin/users/{id}/relationships/{relationshipId}   revoke a relationship
 *   PUT    /admin/users/{id}/status                  ACTIVE | SUSPENDED (ACTIVE also unlocks a locked account)
 *   DELETE /admin/users/{id}                         delete a user
 * </pre>
 *
 * "Users" here and "accounts" in the self-service API are two views of one entity: an admin works on any
 * user, a person works on their own account. Replace the behaviour by registering a bean that implements
 * this interface.
 */
@RequestMapping("/admin")
public interface AdminUserApi extends TskAuthApi {

    @GetMapping("/metadata")
    Map<String, Object> metadata();

    @PostMapping("/roles")
    ResponseEntity<?> createRole(@Valid @RequestBody CreateRoleRequest req, Authentication auth);

    @GetMapping("/users")
    Map<String, Object> list(@RequestParam(name = "page", defaultValue = "0") int page,
                             @RequestParam(name = "size", defaultValue = "20") int size,
                             @RequestParam(name = "q", required = false) String q);

    @PostMapping("/users/{id}/relationships")
    ResponseEntity<?> grantRelationship(@PathVariable("id") String id, @Valid @RequestBody RelationshipRequest req,
                                        Authentication auth);

    @DeleteMapping("/users/{id}/relationships/{relationshipId}")
    ResponseEntity<?> revokeRelationship(@PathVariable("id") String id,
                                         @PathVariable("relationshipId") String relationshipId, Authentication auth);

    @PutMapping("/users/{id}/status")
    ResponseEntity<?> setStatus(@PathVariable("id") String id, @Valid @RequestBody StatusRequest req,
                                Authentication auth);

    @DeleteMapping("/users/{id}")
    ResponseEntity<?> deleteUser(@PathVariable("id") String id, Authentication auth);

    // ── Request bodies ────────────────────────────────────────────────────────

    class RelationshipRequest {
        @NotBlank(message = "role is required")
        @Size(max = 64, message = "role must be at most 64 characters")
        private String role;
        @Size(max = 64, message = "resourceType must be at most 64 characters")
        private String resourceType;
        @Size(max = 100, message = "resourceId must be at most 100 characters")
        private String resourceId;
        /** When true, creates a DENY assignment (explicit block) instead of the default ALLOW grant. */
        private boolean deny;
        public String getRole() { return role; }
        public void setRole(String v) { this.role = v; }
        public String getResourceType() { return resourceType; }
        public void setResourceType(String v) { this.resourceType = v; }
        public String getResourceId() { return resourceId; }
        public void setResourceId(String v) { this.resourceId = v; }
        public boolean isDeny() { return deny; }
        public void setDeny(boolean v) { this.deny = v; }
    }

    class CreateRoleRequest {
        @NotBlank(message = "name is required")
        @Size(max = 64, message = "name must be at most 64 characters")
        private String name;
        @Size(max = 200, message = "at most 200 permissions per role")
        private List<@Size(max = 129, message = "permission must be at most 129 characters") String> permissions;
        public String getName() { return name; }
        public void setName(String v) { this.name = v; }
        public List<String> getPermissions() { return permissions; }
        public void setPermissions(List<String> v) { this.permissions = v; }
    }

    class StatusRequest {
        @NotBlank(message = "status is required")
        @Size(max = 16, message = "status must be at most 16 characters")
        private String status;
        public String getStatus() { return status; }
        public void setStatus(String v) { this.status = v; }
    }
}
