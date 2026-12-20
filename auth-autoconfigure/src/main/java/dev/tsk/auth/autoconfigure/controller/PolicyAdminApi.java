package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

/**
 * Policy administration: create a DRAFT, validate its condition grammar, simulate it against a hypothetical request,
 * then publish it (DRAFT to ACTIVE, the previous ACTIVE becomes DEPRECATED) or disable it (ACTIVE to DISABLED).
 *
 * <pre>
 *   POST /authorization/policies                        create a DRAFT                       201
 *   GET  /authorization/policies?key={policyKey}        every version of one policy          200
 *   POST /authorization/policies/{id}/validations       check its conditions                 200 {valid, error?}
 *   POST /authorization/policies/{id}/simulations       run it against a hypothetical request   200 {allowed, reasonCode}
 *   PUT  /authorization/policies/{id}/status            {"status": "ACTIVE" | "DISABLED"}    publish or disable
 * </pre>
 *
 * The default implementation requires {@code system:config}. Replace the behaviour by registering a bean that
 * implements this interface.
 */
@RequestMapping("/authorization/policies")
public interface PolicyAdminApi extends TskAuthApi {

    @PostMapping
    ResponseEntity<?> createDraft(@Valid @RequestBody CreateDraftRequest req, Authentication auth);

    @GetMapping(params = "key")
    ResponseEntity<?> versions(@RequestParam("key") String policyKey);

    @PostMapping("/{id}/validations")
    ResponseEntity<?> validate(@PathVariable("id") String id);

    @PostMapping("/{id}/simulations")
    ResponseEntity<?> simulate(@PathVariable("id") String id, @Valid @RequestBody SimulateRequest req);

    @PutMapping("/{id}/status")
    ResponseEntity<?> setStatus(@PathVariable("id") String id, @Valid @RequestBody StatusRequest req, Authentication auth);

    class CreateDraftRequest {
        /** Optional: blank/absent = the store generates a key. Column is VARCHAR(64). */
        @Size(max = 64, message = "policyKey must be at most 64 characters")
        private String policyKey;
        @NotBlank(message = "permission is required")
        @Size(max = 129, message = "permission must be at most 129 characters")
        private String permission;
        /** Optional: absent = the policy applies whichever role granted the permission. Column is VARCHAR(64). */
        @Size(max = 64, message = "role must be at most 64 characters")
        private String role;
        @NotBlank(message = "conditionExpression is required")
        @Size(max = 500, message = "conditionExpression must be at most 500 characters")
        private String conditionExpression;
        public String getPolicyKey() { return policyKey; }
        public void setPolicyKey(String v) { this.policyKey = v; }
        public String getPermission() { return permission; }
        public void setPermission(String v) { this.permission = v; }
        public String getRole() { return role; }
        public void setRole(String v) { this.role = v; }
        public String getConditionExpression() { return conditionExpression; }
        public void setConditionExpression(String v) { this.conditionExpression = v; }
    }

    class SimulateRequest {
        @Size(max = 64, message = "principalType must be at most 64 characters")
        private String principalType;
        @NotBlank(message = "principalId is required")
        @Size(max = 100, message = "principalId must be at most 100 characters")
        private String principalId;
        @Size(max = 64, message = "resourceType must be at most 64 characters")
        private String resourceType;
        @Size(max = 100, message = "resourceId must be at most 100 characters")
        private String resourceId;
        public String getPrincipalType() { return principalType; }
        public void setPrincipalType(String v) { this.principalType = v; }
        public String getPrincipalId() { return principalId; }
        public void setPrincipalId(String v) { this.principalId = v; }
        public String getResourceType() { return resourceType; }
        public void setResourceType(String v) { this.resourceType = v; }
        public String getResourceId() { return resourceId; }
        public void setResourceId(String v) { this.resourceId = v; }
    }

    /** The state to put a policy in: ACTIVE publishes it, DISABLED turns it off. */
    class StatusRequest {
        @NotBlank(message = "status is required")
        @Size(max = 16, message = "status must be at most 16 characters")
        private String status;
        public String getStatus() { return status; }
        public void setStatus(String v) { this.status = v; }
    }
}
