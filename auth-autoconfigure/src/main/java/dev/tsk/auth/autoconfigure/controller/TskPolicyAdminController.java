package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.autoconfigure.event.EventPublishing;
import jakarta.validation.constraints.Size;
import dev.tsk.auth.core.authz.Policy;
import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.abac.ConditionRegistry;
import dev.tsk.auth.core.authz.engine.AuthorizationContext;
import dev.tsk.auth.core.authz.engine.AuthorizationDecision;
import dev.tsk.auth.core.authz.engine.PolicySimulator;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.spring.authorize.Authorize;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Optional;

/**
 * Policy administration API: create a {@link Policy#DRAFT}, {@link #validate} its condition
 * grammar, {@link #simulate} it against a hypothetical request through the real
 * {@link dev.tsk.auth.core.authz.engine.PolicyEngine} pipeline (via {@link PolicySimulator}), then
 * {@link #publish} it — DRAFT -&gt; ACTIVE -&gt; DEPRECATED, or ACTIVE -&gt; DISABLED. Every
 * publish/disable transition is recorded to {@code tsk_auth_policy_version_audit} by
 * {@link PolicyPort} itself.
 *
 * Gated by {@code system:config} — the existing coarse "platform administration" permission (see
 * the V1 baseline migration's seed data), consistent with how policy conditions govern access
 * across the whole permission vocabulary, not one resource scope a {@code DelegationGuard} check
 * could bound.
 */
@RestController
public class TskPolicyAdminController implements PolicyAdminApi {

    private final PolicyPort policyPort;
    private final PolicySimulator policySimulator;
    private final ConditionRegistry conditionRegistry;
    private final AuthEventPublisher events;   // null = no events (older constructor)

    public TskPolicyAdminController(PolicyPort policyPort, PolicySimulator policySimulator, ConditionRegistry conditionRegistry) {
        this(policyPort, policySimulator, conditionRegistry, null);
    }

    public TskPolicyAdminController(PolicyPort policyPort, PolicySimulator policySimulator, ConditionRegistry conditionRegistry,
                                 AuthEventPublisher events) {
        this.policyPort = policyPort;
        this.policySimulator = policySimulator;
        this.conditionRegistry = conditionRegistry;
        this.events = events;
    }

    /** The actor is the admin who changed the policy; the event is about the change, not about a user's own account. */
    private void emit(EventType type, String actor, Policy policy) {
        EventPublishing.afterCommit(events, AuthEvent.of(type, actor, "ADMIN", null, null, true, Map.of(
                "policyId", policy.id(), "policyKey", policy.policyKey(), "version", String.valueOf(policy.version()),
                "permission", policy.permission().toString())));
    }

    @Override
    @Authorize("system:config")
    public ResponseEntity<?> createDraft(@Valid @RequestBody CreateDraftRequest req, Authentication auth) {
        Permission permission;
        try {
            permission = Permission.parse(req.getPermission());
        } catch (IllegalArgumentException e) {
            return badRequest("Invalid permission: " + e.getMessage());
        }
        String actor = auth != null ? auth.getName() : null;
        Policy draft = policyPort.createDraft(req.getPolicyKey(), permission, req.getRole(), req.getConditionExpression(), actor);
        return ResponseEntity.ok(toDto(draft));
    }

    @Override
    @Authorize("system:config")
    public ResponseEntity<?> versions(String policyKey) {
        List<Map<String, Object>> versions = policyPort.versionsFor(policyKey).stream().map(this::toDto).toList();
        return ResponseEntity.ok(Map.of("items", versions));
    }

    @Override
    @Authorize("system:config")
    // A failed check is a successful validation call: 200 with {valid: false, error}, as the API documents.
    @SuppressWarnings("java:S6863")
    public ResponseEntity<?> validate(String id) {
        Optional<Policy> policy = policyPort.findById(id);
        if (policy.isEmpty()) return notFound();

        for (String expression : policy.get().conditionExpressions()) {
            try {
                conditionRegistry.parse(expression);
            } catch (RuntimeException e) {
                return ResponseEntity.ok(Map.of("valid", false, "error", String.valueOf(e.getMessage())));
            }
        }
        return ResponseEntity.ok(Map.of("valid", true));
    }

    @Override
    @Authorize("system:config")
    public ResponseEntity<?> simulate(String id, @Valid @RequestBody SimulateRequest req) {
        Optional<Policy> policy = policyPort.findById(id);
        if (policy.isEmpty()) return notFound();

        // If resourceType is provided, resourceId must also be provided
        if (req.getResourceType() != null && !req.getResourceType().isBlank() &&
            (req.getResourceId() == null || req.getResourceId().isBlank())) {
            return badRequest("resourceId is required when resourceType is provided");
        }

        AuthorizationContext.Builder ctxBuilder = AuthorizationContext.builder()
                .principal(PrincipalRef.of(req.getPrincipalType() != null ? req.getPrincipalType() : PrincipalRef.USER_TYPE, req.getPrincipalId()))
                .permission(policy.get().permission());
        if (req.getResourceType() != null && !req.getResourceType().isBlank()) {
            ctxBuilder.resource(ResourceRef.of(req.getResourceType(), req.getResourceId()));
        }

        AuthorizationDecision decision = policySimulator.simulate(policy.get(), ctxBuilder.build());
        return ResponseEntity.ok(Map.of("allowed", decision.allowed(), "reasonCode", decision.reasonCode()));
    }

    /** {@code PUT /{id}/status}: ACTIVE publishes the policy, DISABLED turns it off; any other state is not a move. */
    @Override
    @Authorize("system:config")
    public ResponseEntity<?> setStatus(String id, StatusRequest req, Authentication auth) {
        String status = req.getStatus() == null ? "" : req.getStatus().trim().toUpperCase(java.util.Locale.ROOT);
        return switch (status) {
            case "ACTIVE" -> publish(id, auth);
            case "DISABLED" -> disable(id, auth);
            default -> ResponseEntity.unprocessableEntity()
                    .body(Map.of("success", false, "message", "status must be ACTIVE or DISABLED"));
        };
    }

    @Authorize("system:config")
    ResponseEntity<?> publish(String id, Authentication auth) {
        String actor = auth != null ? auth.getName() : null;
        try {
            Policy published = policyPort.publish(id, actor);
            emit(EventType.POLICY_PUBLISHED, actor, published);
            return ResponseEntity.ok(toDto(published));
        } catch (NoSuchElementException e) {
            return notFound();
        }
    }

    @Authorize("system:config")
    ResponseEntity<?> disable(String id, Authentication auth) {
        String actor = auth != null ? auth.getName() : null;
        try {
            Policy disabled = policyPort.disable(id, actor);
            emit(EventType.POLICY_DISABLED, actor, disabled);
            return ResponseEntity.ok(toDto(disabled));
        } catch (NoSuchElementException e) {
            return notFound();
        }
    }

    private Map<String, Object> toDto(Policy p) {
        Map<String, Object> dto = new LinkedHashMap<>();
        dto.put("id", p.id());
        dto.put("policyKey", p.policyKey());
        dto.put("version", p.version());
        dto.put("status", p.status());
        dto.put("permission", p.permission().toString());
        dto.put("role", p.role());
        dto.put("conditionExpressions", p.conditionExpressions());
        return dto;
    }

    private ResponseEntity<?> notFound() {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("success", false, "message", "Policy not found"));
    }

    private ResponseEntity<?> badRequest(String msg) {
        return ResponseEntity.badRequest().body(Map.of("success", false, "message", msg));
    }

}
