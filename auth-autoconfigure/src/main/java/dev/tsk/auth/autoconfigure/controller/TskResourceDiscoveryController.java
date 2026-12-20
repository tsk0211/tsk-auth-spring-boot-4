package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.authz.rebac.ScopeHierarchyPort;
import dev.tsk.auth.core.authz.resource.ResourceDescriptor;
import dev.tsk.auth.core.authz.resource.ResourceProvider;
import dev.tsk.auth.core.authz.resource.ResourceProviderRegistry;
import dev.tsk.auth.core.authz.resource.ResourceRegistry;
import dev.tsk.auth.spring.authorize.Authorize;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Resource Discovery API — {@code GET /auth/authorization/resources?type=&search=} — lets policy
 * administration UIs (the WHERE step of an Access Policy Builder) look up candidate resources by
 * type without the authorization module or any admin UI hardcoding every resource type the
 * consuming app defines. Backed by the {@link ResourceRegistry} (which types exist, at all) and a
 * per-type {@link ResourceProvider} (how to look up instances of that type) — see
 * {@code ResourceProviderRegistry}.
 *
 * Discovery is itself authorized, not a raw data dump: the coarse {@code identity:role-assign}
 * gate below only proves the caller may administer *something*; the per-resource filter in
 * {@link #resources} further narrows results to resources the caller has some administrative
 * standing on (an active relationship on the resource itself, an ancestor of it, or the GLOBAL
 * scope) — so a scoped admin cannot use discovery to enumerate resources outside their own reach.
 */
@RestController
public class TskResourceDiscoveryController implements ResourceDiscoveryApi {

    private static final int MAX_HIERARCHY_DEPTH = 16;

    private final ResourceRegistry resourceRegistry;
    private final ResourceProviderRegistry resourceProviderRegistry;
    private final RelationshipPort relationshipPort;
    private final ScopeHierarchyPort scopeHierarchyPort;

    public TskResourceDiscoveryController(ResourceRegistry resourceRegistry,
                                        ResourceProviderRegistry resourceProviderRegistry,
                                        RelationshipPort relationshipPort,
                                        ScopeHierarchyPort scopeHierarchyPort) {
        this.resourceRegistry = resourceRegistry;
        this.resourceProviderRegistry = resourceProviderRegistry;
        this.relationshipPort = relationshipPort;
        this.scopeHierarchyPort = scopeHierarchyPort;
    }

    @Override
    @Authorize("identity:role-assign")
    public ResponseEntity<?> resources(@RequestParam("type") String type,
                                       @RequestParam(name = "search", required = false, defaultValue = "") String search,
                                       Authentication auth) {
        Optional<ResourceDescriptor> descriptor = resourceRegistry.byType(type);
        if (descriptor.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of("success", false, "message", "Unknown resource type: " + type));
        }

        String actorId = auth != null ? auth.getName() : null;
        if (actorId == null) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("success", false, "message", "Unauthenticated"));
        }
        PrincipalRef actor = PrincipalRef.user(actorId);

        Optional<ResourceProvider> provider = resourceProviderRegistry.byType(type);
        if (provider.isEmpty()) {
            return ResponseEntity.ok(Map.of("items", List.of()));
        }

        List<Map<String, Object>> items = new ArrayList<>();
        for (ResourceProvider.DiscoveredResource candidate : provider.get().search(search)) {
            ResourceRef ref = ResourceRef.of(type, candidate.id());
            if (hasAdministrativeReach(actor, ref)) {
                items.add(Map.of("id", candidate.id(), "label", candidate.label(), "resourceType", type));
            }
        }
        return ResponseEntity.ok(Map.of("items", items));
    }

    /**
     * Whether {@code actor} holds any active ALLOW relationship on {@code resource} itself, on an
     * ancestor of it, or on the GLOBAL scope — a coarse "has some administrative foothold here"
     * check, deliberately not a full permission-name resolution (that's what actually granting
     * the assignment goes through {@code DelegationGuard} for); this only gates *visibility* in
     * discovery results, not the grant itself. DENY relationships are deliberately excluded — a
     * relationship whose only presence at a scope is an explicit denial confers no standing to
     * see resources there; only {@link Relationship#EFFECT_ALLOW} rows count as "reach."
     */
    private boolean hasAdministrativeReach(PrincipalRef actor, ResourceRef resource) {
        if (hasAllowRelationship(actor, ResourceRef.global())) {
            return true;
        }
        ResourceRef current = resource;
        int depth = 0;
        while (current != null && depth < MAX_HIERARCHY_DEPTH) {
            if (!current.isGlobal() && hasAllowRelationship(actor, current)) {
                return true;
            }
            Optional<ResourceRef> parent = scopeHierarchyPort.parentOf(current);
            if (parent.isEmpty()) {
                break;
            }
            current = parent.get();
            depth++;
        }
        return false;
    }

    private boolean hasAllowRelationship(PrincipalRef actor, ResourceRef resource) {
        return relationshipPort.findBySubjectAndResource(actor, resource).stream().anyMatch(r -> !r.isDeny());
    }
}
