package dev.tsk.sample.it;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.util.Locale;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Who may do what with agents: @Authorize, roles and relationships. The creator is granted ownership by the
 * application (the library does not do it), sharing is a relationship, and roles can be created at runtime.
 */
class AuthorizationIT extends StackTest {

    private static String createAgent(Client owner, String name) {
        Client.Resp r = owner.post("/api/agents", map("name", name, "prompt", "be helpful"));
        assertThat(r.status()).as(r.body()).isEqualTo(201);
        return r.text("id");
    }

    private static void assertDenied(Client.Resp r, String permission) {
        assertThat(r.status()).as(r.body()).isEqualTo(403);
        assertThat(r.text("code")).isEqualTo("ACCESS_DENIED");
        assertThat(r.text("message")).isEqualTo("You do not have permission to perform this action.");
        assertThat(r.text("permission")).isEqualTo(permission);
        assertThat(r.text("requestId")).as("a request id ties the response to the server log").isNotBlank();
        assertThat(r.header("X-Request-Id")).isEqualTo(r.text("requestId"));
        assertThat(r.body()).as("the reason for the denial must not be revealed").doesNotContain("NO_ROLE").doesNotContain("NO_RELATIONSHIP");
    }

    @Test
    void Z1_the_owner_is_allowed_another_user_is_denied_and_anonymous_is_refused() {
        Client ana = Client.newUser("z1a");
        Client bob = Client.newUser("z1b");
        String id = createAgent(ana, "Helper One");

        Client.Resp read = ana.get("/api/agents/" + id);
        assertThat(read.status()).isEqualTo(200);
        assertThat(read.text("ownerId")).isEqualTo(ana.userId);

        assertDenied(bob.get("/api/agents/" + id), "agent:read");
        assertThat(Client.gateway().anonymous("GET", "/api/agents/" + id, null).status()).isEqualTo(401);
    }

    @Test
    void Z2_a_resource_nobody_was_granted_is_denied_the_same_way() {
        Client ana = Client.newUser("z2");
        // A normal user gets the same 403 whether the id exists or not, so the response never confirms an id.
        assertDenied(ana.get("/api/agents/" + UUID.randomUUID()), "agent:read");
    }

    @Test
    void Z3_sharing_is_owner_only_and_revoking_removes_access() {
        Client ana = Client.newUser("z3a");
        Client bob = Client.newUser("z3b");
        Client cy = Client.newUser("z3c");
        String id = createAgent(ana, "Shared Agent");

        assertThat(ana.post("/api/agents/" + id + "/share", map("userId", bob.userId)).status()).isEqualTo(200);

        assertThat(bob.get("/api/agents/" + id).status()).as("a viewer can read").isEqualTo(200);
        assertDenied(bob.call("PUT", "/api/agents/" + id, map("name", "Hacked name")), "agent:update");
        assertDenied(bob.post("/api/agents/" + id + "/share", map("userId", cy.userId)), "agent:share");
        assertDenied(bob.call("DELETE", "/api/agents/" + id, null), "agent:delete");
        assertDenied(cy.get("/api/agents/" + id), "agent:read");

        // sharing again with another role replaces the first grant
        Client.Resp upgrade = ana.post("/api/agents/" + id + "/share", map("userId", bob.userId, "role", "AGENT_EDITOR"));
        assertThat(upgrade.status()).isEqualTo(200);
        assertThat(upgrade.json().get("changed").asBoolean()).isTrue();
        assertThat(bob.call("PUT", "/api/agents/" + id, map("name", "Edited by Bob")).status()).as("an editor can update").isEqualTo(200);
        assertDenied(bob.call("DELETE", "/api/agents/" + id, null), "agent:delete");

        JsonNode access = ana.get("/api/agents/" + id + "/access").json();
        assertThat(access.toString()).contains("AGENT_OWNER", "AGENT_EDITOR", bob.userId);

        Client.Resp unshare = ana.post("/api/agents/" + id + "/unshare", map("userId", bob.userId));
        assertThat(unshare.status()).isEqualTo(200);
        assertThat(unshare.json().get("removed").asInt()).isEqualTo(1);
        assertDenied(bob.get("/api/agents/" + id), "agent:read");
    }

    @Test
    void Z4_the_owner_cannot_be_unshared_and_sharing_validates_its_input() {
        Client ana = Client.newUser("z4a");
        Client bob = Client.newUser("z4b");
        String id = createAgent(ana, "Rules Agent");

        assertThat(ana.post("/api/agents/" + id + "/unshare", map("userId", ana.userId)).status()).isEqualTo(400);
        assertThat(ana.post("/api/agents/" + id + "/share", map("userId", ana.userId)).status()).isEqualTo(400);
        assertThat(ana.post("/api/agents/" + id + "/share", map("userId", bob.userId, "role", "AGENT_OWNER")).status())
                .as("ownership cannot be handed out by sharing").isEqualTo(400);
        assertThat(ana.post("/api/agents/" + id + "/share", map("role", "AGENT_VIEWER")).status()).isEqualTo(400);
    }

    @Test
    void Z5_a_list_shows_only_what_the_caller_may_see() {
        Client ana = Client.newUser("z5a");
        Client bob = Client.newUser("z5b");
        String mine = createAgent(ana, "Ana private");
        String shared = createAgent(ana, "Ana shared");
        String bobs = createAgent(bob, "Bob own");
        ana.post("/api/agents/" + shared + "/share", map("userId", bob.userId));

        String bobList = bob.get("/api/agents").body();
        assertThat(bobList).contains(shared).contains(bobs).doesNotContain(mine);
        assertThat(ana.get("/api/agents").body()).contains(mine).contains(shared).doesNotContain(bobs);
    }

    @Test
    void Z6_a_global_permission_endpoint_is_for_the_platform_owner_only() {
        Client user = Client.newUser("z6");
        assertDenied(user.get("/api/admin/summary"), "system:config");

        Client owner = Client.owner();
        Client.Resp r = owner.get("/api/admin/summary");
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.json().get("agents").asLong()).isGreaterThanOrEqualTo(0);
    }

    @Test
    void Z7_the_platform_owner_sees_every_agent() {
        Client ana = Client.newUser("z7");
        String id = createAgent(ana, "Visible to the owner");
        Client owner = Client.owner();
        assertThat(owner.get("/api/agents").body()).contains(id);
        assertThat(owner.get("/api/agents/" + id).status()).isEqualTo(200);
        assertThat(owner.get("/api/agents/" + UUID.randomUUID()).status()).as("an admin may learn an id is unknown").isEqualTo(404);
    }

    @Test
    void Z8_a_role_created_at_runtime_through_the_admin_api_takes_effect_and_can_be_revoked() {
        Client owner = Client.owner();
        Client ana = Client.newUser("z8a");
        Client cy = Client.newUser("z8c");
        String id = createAgent(ana, "Audited Agent");

        // 1. The application seeded the agent:* permissions at startup, so the admin API knows them.
        JsonNode meta = owner.get("/v1/auth/admin/metadata").json();
        assertThat(meta.get("permissions").toString()).contains("agent:read", "agent:update", "agent:share");

        // 2. Create a brand new role from a known permission.
        String role = "AUDITOR_" + UUID.randomUUID().toString().replace("-", "").substring(0, 8).toUpperCase(Locale.ROOT);
        Client.Resp created = owner.post("/v1/auth/admin/roles", map("name", role, "permissions", java.util.List.of("agent:read")));
        assertThat(created.status()).as(created.body()).isEqualTo(200);

        // 3. Before the grant, the user is denied.
        assertDenied(cy.get("/api/agents/" + id), "agent:read");

        // 4. Grant the role on this one agent.
        Client.Resp grant = owner.post("/v1/auth/admin/users/" + cy.userId + "/relationships",
                map("role", role, "resourceType", "agent", "resourceId", id));
        assertThat(grant.status()).as(grant.body()).isEqualTo(200);
        String relationshipId = grant.text("id");

        assertThat(cy.get("/api/agents/" + id).status()).as("the new role grants read").isEqualTo(200);
        assertDenied(cy.call("PUT", "/api/agents/" + id, map("name", "Nope nope")), "agent:update");
        assertDenied(cy.get("/api/agents/" + UUID.randomUUID()), "agent:read");

        // 5. Revoke it.
        assertThat(owner.call("DELETE", "/v1/auth/admin/users/" + cy.userId + "/relationships/" + relationshipId, null).status()).isEqualTo(200);
        assertDenied(cy.get("/api/agents/" + id), "agent:read");
    }

    @Test
    void Z9_role_creation_follows_the_rules() {
        Client owner = Client.owner();
        Client user = Client.newUser("z9");

        Client.Resp reserved = owner.post("/v1/auth/admin/roles", map("name", "OWNER", "permissions", java.util.List.of("agent:read")));
        assertThat(reserved.status()).as("OWNER is reserved").isEqualTo(403);
        assertThat(reserved.text("message")).isEqualTo("OWNER cannot be created through this API");
        assertThat(owner.post("/v1/auth/admin/roles", map("name", "AGENT_VIEWER", "permissions", java.util.List.of("agent:read"))).status())
                .as("a role name can only be created once").isEqualTo(400);
        assertThat(owner.post("/v1/auth/admin/roles", map("name", "bad name", "permissions", java.util.List.of("agent:read"))).status())
                .as("name pattern").isEqualTo(400);
        assertThat(owner.post("/v1/auth/admin/roles", map("name", "NOPE_ROLE", "permissions", java.util.List.of("no:such-permission"))).status())
                .as("permission must already exist").isEqualTo(400);
        assertThat(user.post("/v1/auth/admin/roles", map("name", "SNEAKY", "permissions", java.util.List.of("agent:read"))).status())
                .as("a normal user cannot create roles").isIn(401, 403);
    }

    @Test
    void Z10_new_agents_are_validated() {
        Client ana = Client.newUser("z10");
        Client.Resp tooShort = ana.post("/api/agents", map("name", "x"));
        assertThat(tooShort.status()).isEqualTo(400);
        assertThat(tooShort.json().get("errors").has("name")).isTrue();
        assertThat(ana.post("/api/agents", "not json").status()).isEqualTo(400);
    }
}
