package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.authz.Policy;
import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.abac.ConditionRegistry;
import dev.tsk.auth.core.authz.engine.AuthorizationDecision;
import dev.tsk.auth.core.authz.engine.PolicySimulator;
import dev.tsk.auth.core.authz.rbac.Permission;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class PolicyAdminControllerTest {

    /** In-memory PolicyPort implementing the full lifecycle contract, mirroring JpaPolicyStore's semantics. */
    static class FakePolicyPort implements PolicyPort {
        final Map<String, Policy> byId = new HashMap<>();

        @Override
        public List<Policy> policiesFor(Permission permission, String role) {
            List<Policy> out = new ArrayList<>();
            for (Policy p : byId.values()) {
                if (p.isActive() && p.permission().equals(permission) && (p.role() == null || p.role().equals(role))) out.add(p);
            }
            return out;
        }

        @Override
        public Policy createDraft(String policyKey, Permission permission, String role, String conditionExpression, String createdBy) {
            String key = policyKey == null || policyKey.isBlank() ? "key-" + UUID.randomUUID() : policyKey;
            int nextVersion = (int) byId.values().stream().filter(p -> p.policyKey().equals(key)).count() + 1;
            Policy draft = new Policy("id-" + UUID.randomUUID(), key, nextVersion, Policy.DRAFT, permission, role, List.of(conditionExpression));
            byId.put(draft.id(), draft);
            return draft;
        }

        @Override
        public Optional<Policy> findById(String id) { return Optional.ofNullable(byId.get(id)); }

        @Override
        public List<Policy> versionsFor(String policyKey) {
            return byId.values().stream().filter(p -> p.policyKey().equals(policyKey)).sorted((a, b) -> Integer.compare(a.version(), b.version())).toList();
        }

        @Override
        public Policy publish(String id, String activatedBy) {
            Policy target = byId.get(id);
            if (target == null) throw new NoSuchElementException();
            for (Policy p : new ArrayList<>(byId.values())) {
                if (p.policyKey().equals(target.policyKey()) && p.isActive() && !p.id().equals(id)) {
                    byId.put(p.id(), new Policy(p.id(), p.policyKey(), p.version(), Policy.DEPRECATED, p.permission(), p.role(), p.conditionExpressions()));
                }
            }
            Policy activated = new Policy(target.id(), target.policyKey(), target.version(), Policy.ACTIVE, target.permission(), target.role(), target.conditionExpressions());
            byId.put(id, activated);
            return activated;
        }

        @Override
        public Policy disable(String id, String disabledBy) {
            Policy target = byId.get(id);
            if (target == null) throw new NoSuchElementException();
            Policy disabled = new Policy(target.id(), target.policyKey(), target.version(), Policy.DISABLED, target.permission(), target.role(), target.conditionExpressions());
            byId.put(id, disabled);
            return disabled;
        }
    }

    private FakePolicyPort policyPort;
    private PolicySimulator policySimulator;
    private TskPolicyAdminController controller;
    private Authentication actorAuth;

    @BeforeEach
    void setUp() {
        policyPort = new FakePolicyPort();
        policySimulator = mock(PolicySimulator.class);
        controller = new TskPolicyAdminController(policyPort, policySimulator, new ConditionRegistry());
        actorAuth = new UsernamePasswordAuthenticationToken("admin-1", null, List.of());
    }

    @Test
    void createDraft_persistsAsDraft() {
        PolicyAdminApi.CreateDraftRequest req = new PolicyAdminApi.CreateDraftRequest();
        req.setPermission("project:read");
        req.setRole("VIEWER");
        req.setConditionExpression("actor.tenantId == resource.tenantId");

        ResponseEntity<?> resp = controller.createDraft(req, actorAuth);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) resp.getBody();
        assertThat(body.get("status")).isEqualTo(Policy.DRAFT);
        assertThat(body.get("version")).isEqualTo(1);
    }

    @Test
    void createDraft_invalidPermission_badRequest() {
        PolicyAdminApi.CreateDraftRequest req = new PolicyAdminApi.CreateDraftRequest();
        req.setPermission("not-a-permission");
        req.setConditionExpression("true == true");

        ResponseEntity<?> resp = controller.createDraft(req, actorAuth);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    void validate_wellFormedExpression_valid() {
        Policy draft = policyPort.createDraft("k1", new Permission("project", "read"), "VIEWER",
                "actor.tenantId == resource.tenantId", "admin-1");

        ResponseEntity<?> resp = controller.validate(draft.id());

        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) resp.getBody();
        assertThat(body.get("valid")).isEqualTo(true);
    }

    @Test
    void validate_malformedExpression_invalid() {
        Policy draft = policyPort.createDraft("k1", new Permission("project", "read"), "VIEWER",
                "this is not valid grammar", "admin-1");

        ResponseEntity<?> resp = controller.validate(draft.id());

        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) resp.getBody();
        assertThat(body.get("valid")).isEqualTo(false);
    }

    @Test
    void validate_unknownId_notFound() {
        ResponseEntity<?> resp = controller.validate("does-not-exist");
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
    }

    @Test
    void simulate_delegatesToPolicySimulatorWithTheCandidatePolicy() {
        Policy draft = policyPort.createDraft("k1", new Permission("project", "read"), "VIEWER",
                "actor.tenantId == resource.tenantId", "admin-1");
        when(policySimulator.simulate(any(), any())).thenReturn(AuthorizationDecision.allow());

        PolicyAdminApi.SimulateRequest req = new PolicyAdminApi.SimulateRequest();
        req.setPrincipalId("alice");
        req.setResourceType("project");
        req.setResourceId("px");

        ResponseEntity<?> resp = controller.simulate(draft.id(), req);

        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) resp.getBody();
        assertThat(body.get("allowed")).isEqualTo(true);
        assertThat(body.get("reasonCode")).isEqualTo(AuthorizationDecision.ALLOWED_REASON);
    }

    @Test
    void publish_activatesDraft() {
        Policy draft = policyPort.createDraft("k1", new Permission("project", "read"), "VIEWER",
                "actor.tenantId == resource.tenantId", "admin-1");

        ResponseEntity<?> resp = controller.publish(draft.id(), actorAuth);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(policyPort.findById(draft.id()).orElseThrow().status()).isEqualTo(Policy.ACTIVE);
    }

    @Test
    void publish_unknownId_notFound() {
        ResponseEntity<?> resp = controller.publish("does-not-exist", actorAuth);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
    }

    @Test
    void disable_deactivatesPolicy() {
        Policy draft = policyPort.createDraft("k1", new Permission("project", "read"), "VIEWER",
                "actor.tenantId == resource.tenantId", "admin-1");
        policyPort.publish(draft.id(), "admin-1");

        ResponseEntity<?> resp = controller.disable(draft.id(), actorAuth);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(policyPort.findById(draft.id()).orElseThrow().status()).isEqualTo(Policy.DISABLED);
    }
}
