package dev.tsk.sample.it;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.function.Predicate;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The audit trail against the real stack (real PostgreSQL, so migrations V17 and V18 and the JDBC store run for real): who did
 * what to which thing and when, the AUDITOR role, the export, and the rule that you may only act on someone whose access you
 * strictly exceed. Entries are written by a background thread, so reads wait for them to appear.
 */
class AuditIT extends StackTest {

    private static Client sharedOwner;

    /** One owner sign-in for the whole class: the owner may hold only so many sessions at once. */
    private static synchronized Client owner() {
        if (sharedOwner == null) sharedOwner = Client.owner();
        return sharedOwner;
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static JsonNode audit(Client reader, String query) {
        Client.Resp r = reader.get("/v1/auth/admin/audit?" + query);
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        return r.json().get("items");
    }

    /** Reads the trail until {@code done} is satisfied (the writer is asynchronous), then returns what it saw. */
    private static JsonNode awaitAudit(Client reader, String query, Predicate<JsonNode> done) {
        long deadline = System.currentTimeMillis() + 15_000;
        JsonNode items = audit(reader, query);
        while (!done.test(items) && System.currentTimeMillis() < deadline) {
            sleep(150);
            items = audit(reader, query);
        }
        return items;
    }

    private static JsonNode awaitAudit(Client reader, String query) {
        return awaitAudit(reader, query, items -> !items.isEmpty());
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static boolean has(JsonNode items, String type) {
        for (JsonNode item : items) if (type.equals(item.get("type").asText())) return true;
        return false;
    }

    private static List<String> actions(JsonNode items) {
        List<String> out = new ArrayList<>();
        for (JsonNode item : items) out.add(item.path("action").asText());
        return out;
    }

    private static String newRole(Client owner, String prefix, List<String> permissions) {
        String role = prefix + UUID.randomUUID().toString().replace("-", "").substring(0, 8).toUpperCase(Locale.ROOT);
        assertThat(owner.post("/v1/auth/admin/roles", map("name", role, "permissions", permissions)).status()).isEqualTo(200);
        return role;
    }

    private static Client.Resp assign(Client owner, String userId, String role) {
        Client.Resp r = owner.post("/v1/auth/admin/users/" + userId + "/relationships", map("role", role));
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        return r;
    }

    // ── what is recorded ────────────────────────────────────────────────────────

    @Test
    void Y1_sign_up_login_and_a_failed_login_are_in_the_audit_trail() {
        Client owner = owner();
        Client user = Client.newUser("y1");

        // a wrong password for a real account
        Client other = Client.gateway();
        String loginId = other.startLogin(user.email);
        assertThat(other.submitFactor(loginId, map("value", "definitely-not-the-password")).status()).isEqualTo(401);

        JsonNode mine = awaitAudit(owner, "userId=" + user.userId + "&size=100",
                items -> has(items, "USER_CREATED") && has(items, "LOGIN_SUCCESS") && has(items, "LOGIN_FAILURE"));
        assertThat(has(mine, "USER_CREATED")).as("sign-up: " + mine).isTrue();
        assertThat(has(mine, "LOGIN_SUCCESS")).as("login").isTrue();
        assertThat(has(mine, "LOGIN_FAILURE")).as("failed login").isTrue();

        JsonNode failure = awaitAudit(owner, "type=LOGIN_FAILURE&userId=" + user.userId).get(0);
        assertThat(failure.get("success").asBoolean()).isFalse();
        assertThat(failure.get("outcome").asText()).isEqualTo("FAILED");
        assertThat(failure.get("occurredAt").asText()).isNotBlank();
        assertThat(failure.get("id").asText()).isNotBlank();
        assertThat(failure.get("ipAddress").asText()).as("where it came from").isNotBlank();
        assertThat(failure.get("requestId").asText()).as("which request").isNotBlank();
    }

    @Test
    void Y2_only_someone_with_the_audit_permission_can_read_it_and_reading_is_audited() {
        Client owner = owner();
        Client user = Client.newUser("y2");

        assertThat(user.get("/v1/auth/admin/audit").status()).as("a normal user").isIn(401, 403);
        assertThat(Client.gateway().get("/v1/auth/admin/audit").status()).as("nobody signed in").isIn(401, 403);

        audit(owner, "type=LOGIN_SUCCESS&size=1");
        JsonNode views = awaitAudit(owner, "type=AUDIT_VIEWED&size=5");
        assertThat(views).as("reading the trail is itself recorded").isNotEmpty();
        assertThat(owner.get("/v1/auth/admin/audit?type=NOT_AN_EVENT").status()).isEqualTo(400);
        assertThat(owner.get("/v1/auth/admin/audit?from=yesterday").status()).isEqualTo(400);
        assertThat(owner.get("/v1/auth/admin/audit?outcome=maybe").status()).isEqualTo(400);
    }

    @Test
    void Y3_you_cannot_delete_someone_of_equal_access_and_the_refusal_is_audited() {
        Client owner = owner();
        Client first = Client.newUser("y3a");
        Client second = Client.newUser("y3b");
        Client ordinary = Client.newUser("y3c");

        // a "project manager": may look users up and delete them, nothing more than that
        String role = newRole(owner, "PM_", List.of("identity:user-read", "identity:user-delete"));
        assign(owner, first.userId, role);
        assign(owner, second.userId, role);
        // the new role is in the token from the next sign-in
        assertThat(first.login(first.email, Client.PASSWORD).status()).isEqualTo(201);
        assertThat(second.login(second.email, Client.PASSWORD).status()).isEqualTo(201);

        // equal access: refused, nothing deleted
        Client.Resp refused = first.call("DELETE", "/v1/auth/admin/users/" + second.userId, null);
        assertThat(refused.status()).as(refused.body()).isEqualTo(403);
        assertThat(refused.text("message")).contains("equal to or greater");
        assertThat(Client.gateway().login(second.email, Client.PASSWORD).status()).as("the other manager can still sign in").isEqualTo(201);

        // the refusal is on the record: who tried, what, and on whom
        JsonNode denied = awaitAudit(owner, "type=ADMIN_ACTION_DENIED&userId=" + second.userId);
        assertThat(denied.get(0).get("metadata").get("action").asText()).isEqualTo("deleteUser");
        assertThat(denied.get(0).get("metadata").get("by").asText()).isEqualTo(first.userId);
        assertThat(denied.get(0).get("actorId").asText()).as("the one who tried").isEqualTo(first.userId);
        assertThat(denied.get(0).get("subjectId").asText()).as("the one it was tried on").isEqualTo(second.userId);
        assertThat(denied.get(0).get("outcome").asText()).isEqualTo("DENIED");

        // a manager may still delete an ordinary user: they hold everything that user has, and more
        Client.Resp ok = first.call("DELETE", "/v1/auth/admin/users/" + ordinary.userId, null);
        assertThat(ok.status()).as(ok.body()).isEqualTo(200);
        JsonNode deleted = awaitAudit(owner, "type=USER_DELETED&userId=" + ordinary.userId);
        assertThat(deleted.get(0).get("actorId").asText()).isEqualTo(first.userId);
        assertThat(deleted.get(0).get("changes").get(0).get("to").asText()).isEqualTo("DELETED");

        // the owner is above both managers
        assertThat(owner.call("DELETE", "/v1/auth/admin/users/" + second.userId, null).status()).isEqualTo(200);
        assertThat(Client.gateway().login(second.email, Client.PASSWORD).status()).as("deleted").isIn(401, 403);
    }

    @Test
    void Y4_the_owner_cannot_be_touched_through_the_api_by_anyone() {
        Client owner = owner();
        Client user = Client.newUser("y4");
        String ownerId = owner.userId;

        assertThat(owner.call("DELETE", "/v1/auth/admin/users/" + ownerId, null).status()).as("not even themselves").isEqualTo(403);
        assertThat(awaitAudit(owner, "type=ADMIN_ACTION_DENIED&userId=" + ownerId)).isNotEmpty();
        assertThat(user.call("DELETE", "/v1/auth/admin/users/" + ownerId, null).status()).isIn(401, 403);
    }

    // ── an application's own actions ────────────────────────────────────────────

    @Test
    void Y5_an_applications_actions_are_recorded_with_who_when_to_what_and_from_what_to_what() {
        Client owner = owner();
        Client user = Client.newUser("y5");
        Client member = Client.newUser("y5m");

        Client.Resp created = user.post("/app/workspaces", map("name", "Alpha"));
        assertThat(created.status()).as(created.body()).isEqualTo(201);
        String ws = created.text("id");
        assertThat(user.call("PUT", "/app/workspaces/" + ws, map("name", "Beta")).status()).isEqualTo(200);
        assertThat(user.post("/app/workspaces/" + ws + "/members", map("userId", member.userId)).status()).isEqualTo(200);
        assertThat(user.call("DELETE", "/app/workspaces/" + ws + "/members/" + member.userId, null).status()).isEqualTo(200);
        assertThat(user.get("/app/workspaces/" + ws).status()).as("a read").isEqualTo(200);

        // everything that happened inside this workspace, newest first
        JsonNode inWorkspace = awaitAudit(owner, "scope=" + ws + "&size=50", items -> items.size() >= 3);
        assertThat(actions(inWorkspace)).containsExactlyInAnyOrder("workspace.rename", "workspace.member.add", "workspace.member.remove");

        JsonNode rename = awaitAudit(owner, "action=workspace.rename&scope=" + ws).get(0);
        assertThat(rename.get("actorId").asText()).isEqualTo(user.userId);
        assertThat(rename.get("subjectType").asText()).isEqualTo("workspace");
        assertThat(rename.get("subjectId").asText()).isEqualTo(ws);
        assertThat(rename.get("outcome").asText()).isEqualTo("SUCCESS");
        assertThat(rename.get("changes").get(0).get("field").asText()).isEqualTo("name");
        assertThat(rename.get("changes").get(0).get("from").asText()).isEqualTo("Alpha");
        assertThat(rename.get("changes").get(0).get("to").asText()).isEqualTo("Beta");
        assertThat(rename.get("ipAddress").asText()).isNotBlank();
        assertThat(rename.get("occurredAt").asText()).isNotBlank();

        // "who removed that person from the workspace, and when"
        JsonNode removal = audit(owner, "action=workspace.member.remove&scope=" + ws).get(0);
        assertThat(removal.get("actorId").asText()).isEqualTo(user.userId);
        assertThat(removal.get("subjectId").asText()).isEqualTo(member.userId);

        // the secured endpoint with no annotation at all was recorded by default; an explicit entry is not repeated; a read is not recorded
        JsonNode byUser = awaitAudit(owner, "actor=" + user.userId + "&type=ACTION&size=100", items -> actions(items).contains("POST /app/workspaces"));
        assertThat(actions(byUser)).contains("POST /app/workspaces")
                .doesNotContain("PUT /app/workspaces/{id}", "GET /app/workspaces/{id}", "POST /app/workspaces/{id}/members");
        assertThat(actions(byUser).stream().filter("workspace.rename"::equals).count()).as("one entry for the rename, not two").isEqualTo(1);
    }

    @Test
    void Y6_a_persons_whole_activity_in_a_period_by_actor_by_subject_or_both() {
        Client owner = owner();
        Client target = Client.newUser("y6t");
        Instant before = Instant.now().minusSeconds(60);

        assertThat(owner.call("PUT", "/v1/auth/admin/users/" + target.userId + "/status", map("status", "SUSPENDED")).status()).isEqualTo(200);

        String window = "&from=" + enc(before.toString()) + "&to=" + enc(Instant.now().plusSeconds(60).toString());
        // done to them: the suspension; done by them: not that; done by the owner: that; either way: that and their own sign-up
        assertThat(actions(personal(owner, target.userId, "subject", window, "user.suspended"))).contains("user.suspended");
        assertThat(actions(personal(owner, target.userId, "actor", window, "user.created"))).as("they suspended nobody").doesNotContain("user.suspended");
        assertThat(actions(personal(owner, owner.userId, "actor", window, "user.suspended"))).as("the owner did it").contains("user.suspended");
        assertThat(actions(personal(owner, target.userId, "any", window, "user.suspended"))).contains("user.suspended", "user.created");
        assertThat(owner.get("/v1/auth/admin/audit/users/" + target.userId + "?as=nobody").status()).isEqualTo(400);

        JsonNode suspension = awaitAudit(owner, "userId=" + target.userId + "&type=USER_SUSPENDED").get(0);
        assertThat(suspension.get("actorId").asText()).as("who suspended").isEqualTo(owner.userId);
        assertThat(suspension.get("subjectId").asText()).as("who was suspended").isEqualTo(target.userId);
        assertThat(suspension.get("changes").get(0).get("from").asText()).isEqualTo("ACTIVE");
        assertThat(suspension.get("changes").get(0).get("to").asText()).isEqualTo("SUSPENDED");
    }

    // ── the auditor, and the export ─────────────────────────────────────────────

    @Test
    void Y7_an_auditor_can_read_and_export_everything_and_change_nothing() {
        Client owner = owner();
        Client auditor = Client.newUser("y7aud");
        Client user = Client.newUser("y7u");
        Client worker = Client.newUser("y7w");

        assign(owner, auditor.userId, "AUDITOR");
        assertThat(auditor.login(auditor.email, Client.PASSWORD).status()).isEqualTo(201);

        // something to find: a workspace renamed by the worker
        String ws = worker.post("/app/workspaces", map("name", "Before")).text("id");
        assertThat(worker.call("PUT", "/app/workspaces/" + ws, map("name", "After")).status()).isEqualTo(200);
        awaitAudit(auditor, "action=workspace.rename&scope=" + ws);

        // read
        assertThat(auditor.get("/v1/auth/admin/audit?size=1").status()).isEqualTo(200);
        // export: the same search as a file, with the change spelled out
        Client.Resp csv = auditor.get("/v1/auth/admin/audit/export?format=csv&actor=" + worker.userId);
        assertThat(csv.status()).as(csv.body()).isEqualTo(200);
        assertThat(csv.headers().firstValue("Content-Disposition").orElse("")).contains("attachment").contains(".csv");
        List<String> lines = csv.body().lines().toList();
        assertThat(lines.get(0)).startsWith("id,occurredAt,type,action,outcome,actorId");
        assertThat(lines).anyMatch(l -> l.contains("workspace.rename") && l.contains("name: Before -> After") && l.contains(worker.userId));

        Client.Resp nd = auditor.get("/v1/auth/admin/audit/export?format=ndjson&scope=" + ws);
        assertThat(nd.status()).isEqualTo(200);
        assertThat(nd.body().lines().filter(l -> !l.isBlank()).count()).isGreaterThanOrEqualTo(1);
        assertThat(nd.json().get("action").asText()).isEqualTo("workspace.rename");

        // change nothing: no deleting, suspending, granting or defining roles
        assertThat(auditor.call("DELETE", "/v1/auth/admin/users/" + user.userId, null).status()).isEqualTo(403);
        assertThat(auditor.post("/v1/auth/admin/users/" + user.userId + "/relationships", map("role", "ADMIN")).status()).isEqualTo(403);
        assertThat(auditor.post("/v1/auth/admin/roles", map("name", "SNEAKY", "permissions", List.of("identity:user-read"))).status()).isEqualTo(403);

        // the export itself is on the record: who took a copy, with which filters, and how many rows
        JsonNode exports = awaitAudit(owner, "type=AUDIT_EXPORTED&userId=" + auditor.userId + "&size=20",
                items -> items.size() >= 4);   // two exports, each recorded when it starts and when it ends
        assertThat(exports.size()).isGreaterThanOrEqualTo(4);
        boolean finishedWithRows = false;
        for (JsonNode e : exports) finishedWithRows |= "finished".equals(e.path("metadata").path("phase").asText()) && e.path("metadata").has("rows");
        assertThat(finishedWithRows).isTrue();
    }

    @Test
    void Y8_an_admin_can_read_the_trail_but_cannot_take_a_copy_away() {
        Client owner = owner();
        Client admin = Client.newUser("y8a");
        assign(owner, admin.userId, "ADMIN");
        assertThat(admin.login(admin.email, Client.PASSWORD).status()).isEqualTo(201);

        assertThat(admin.get("/v1/auth/admin/audit?size=1").status()).isEqualTo(200);
        Client.Resp export = admin.get("/v1/auth/admin/audit/export");
        assertThat(export.status()).as("export is a separate permission").isEqualTo(403);
        Client someone = Client.newUser("y8s");
        assertThat(admin.post("/v1/auth/admin/users/" + someone.userId + "/relationships", map("role", "AUDITOR")).status())
                .as("an ADMIN cannot hand out a power it does not hold").isEqualTo(403);
        assertThat(awaitAudit(owner, "type=ACCESS_DENIED&userId=" + admin.userId)).isNotEmpty();
    }

    @Test
    void Y9_peers_cannot_suspend_or_deny_each_other_but_the_owner_can_act_on_them() {
        Client owner = owner();
        Client a = Client.newUser("y9a");
        Client b = Client.newUser("y9b");
        assign(owner, a.userId, "ADMIN");
        assign(owner, b.userId, "ADMIN");
        assertThat(a.login(a.email, Client.PASSWORD).status()).isEqualTo(201);

        Client.Resp suspend = a.call("PUT", "/v1/auth/admin/users/" + b.userId + "/status", map("status", "SUSPENDED"));
        assertThat(suspend.status()).as(suspend.body()).isEqualTo(403);
        assertThat(suspend.text("message")).contains("equal to or greater");
        Client.Resp deny = a.post("/v1/auth/admin/users/" + b.userId + "/relationships", map("role", "USER", "deny", true));
        assertThat(deny.status()).as(deny.body()).isEqualTo(403);
        assertThat(Client.gateway().login(b.email, Client.PASSWORD).status()).as("b was left alone").isEqualTo(201);

        assertThat(awaitAudit(owner, "type=ADMIN_ACTION_DENIED&userId=" + b.userId)).isNotEmpty();
        assertThat(owner.call("PUT", "/v1/auth/admin/users/" + b.userId + "/status", map("status", "SUSPENDED")).status()).isEqualTo(200);
    }

    // ── what could they do at that moment ──────────────────────────────────────

    @Test
    void Y10_what_a_person_could_do_at_a_past_moment_follows_the_grants_and_revocations() {
        Client owner = owner();
        Client user = Client.newUser("y10");
        String role = newRole(owner, "PROJ_", List.of("data:read"));

        sleep(100);
        Instant beforeGrant = Instant.now();
        sleep(100);
        String relationshipId = assign(owner, user.userId, role).text("id");
        sleep(100);
        Instant whileHeld = Instant.now();
        sleep(100);
        assertThat(owner.call("DELETE", "/v1/auth/admin/users/" + user.userId + "/relationships/" + relationshipId, null).status()).isEqualTo(200);
        sleep(100);
        Instant afterRevoke = Instant.now();

        awaitAudit(owner, "type=ROLE_REMOVED&userId=" + user.userId);
        assertThat(rolesAt(owner, user.userId, beforeGrant)).as("before they were given it").doesNotContain(role);
        assertThat(rolesAt(owner, user.userId, whileHeld)).as("while they held it").contains(role);
        assertThat(rolesAt(owner, user.userId, afterRevoke)).as("after it was taken away").doesNotContain(role);
        assertThat(owner.get("/v1/auth/admin/audit/access?userId=" + user.userId + "&at=soon").status()).isEqualTo(400);

        // and the entries say who gave it, who took it away, and what
        JsonNode grant = awaitAudit(owner, "type=ROLE_ASSIGNED&userId=" + user.userId).get(0);
        assertThat(grant.get("actorId").asText()).isEqualTo(owner.userId);
        assertThat(grant.get("changes").get(0).get("to").asText()).contains(role);
        JsonNode revoke = awaitAudit(owner, "type=ROLE_REMOVED&userId=" + user.userId).get(0);
        assertThat(revoke.get("changes").get(0).get("from").asText()).contains(role);
    }

    /** What the trail holds about one person in a window (as the one who acted, the one acted on, or either), once {@code expected} is in it. */
    private static JsonNode personal(Client reader, String userId, String as, String window, String expected) {
        long deadline = System.currentTimeMillis() + 15_000;
        JsonNode items;
        while (true) {
            Client.Resp r = reader.get("/v1/auth/admin/audit/users/" + userId + "?as=" + as + "&size=100" + window);
            assertThat(r.status()).as(r.body()).isEqualTo(200);
            items = r.json().get("items");
            if (expected == null || actions(items).contains(expected) || System.currentTimeMillis() > deadline) return items;
            sleep(150);
        }
    }

    private static List<String> rolesAt(Client reader, String userId, Instant at) {
        Client.Resp r = reader.get("/v1/auth/admin/audit/access?userId=" + userId + "&at=" + enc(at.toString()));
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        List<String> roles = new ArrayList<>();
        for (JsonNode role : r.json().get("roles")) roles.add(role.get("role").asText());
        return roles;
    }

    // ── a person's own activity ─────────────────────────────────────────────────

    @Test
    void Y11_a_person_sees_their_own_activity_and_nobody_elses() {
        Client user = Client.newUser("y11");
        Client other = Client.newUser("y11o");

        Client.Resp mine = Client.gateway().login(user.email, Client.PASSWORD);   // a second sign-in, from "another device"
        assertThat(mine.status()).isEqualTo(201);

        long deadline = System.currentTimeMillis() + 15_000;
        JsonNode items = null;
        while (System.currentTimeMillis() < deadline) {
            Client.Resp r = user.get("/v1/auth/accounts/" + user.userId + "/activity");
            assertThat(r.status()).as(r.body()).isEqualTo(200);
            items = r.json().get("items");
            if (items.size() >= 2) break;
            sleep(150);
        }
        assertThat(items.size()).isGreaterThanOrEqualTo(2);
        JsonNode first = items.get(0);
        assertThat(first.get("doneBy").asText()).isEqualTo("you");
        assertThat(first.get("at").asText()).isNotBlank();
        assertThat(first.get("action").asText()).isNotBlank();
        assertThat(first.get("ipAddress").asText()).isNotBlank();
        assertThat(first.has("actorId")).as("no internal ids or metadata").isFalse();

        assertThat(user.get("/v1/auth/accounts/" + other.userId + "/activity").status()).as("someone else's").isEqualTo(403);
        assertThat(Client.gateway().get("/v1/auth/accounts/" + user.userId + "/activity").status()).isEqualTo(401);
    }

    // ── retention is off, and the application says so ───────────────────────────

    @Test
    void Y13_retention_is_off_by_default_and_the_start_up_log_warns_about_it() throws Exception {
        String log = java.nio.file.Files.readString(java.nio.file.Path.of("target", "it-logs", "auth.log"));

        assertThat(log).contains("Audit retention is OFF").contains("tsk.auth.audit.retention.enabled=true");
        assertThat(log).as("the AUDITOR role was created by the audit module").contains("Created the AUDITOR role");
    }

    // ── it must not slow the request down ──────────────────────────────────────

    @Test
    void Y12_auditing_a_request_adds_milliseconds_not_a_database_write_to_it() {
        Client user = Client.newUser("y12");
        String ws = user.post("/app/workspaces", map("name", "Speed")).text("id");

        // the same endpoint family: a read that is not audited, and a rename that is (an @Audited entry plus the explicit one)
        int rounds = 40;
        for (int i = 0; i < 10; i++) {   // warm up
            user.get("/app/workspaces/" + ws);
            user.call("PUT", "/app/workspaces/" + ws, map("name", "N" + i));
        }
        List<Long> plain = new ArrayList<>();
        List<Long> audited = new ArrayList<>();
        for (int i = 0; i < rounds; i++) {
            long t0 = System.nanoTime();
            assertThat(user.get("/app/workspaces/" + ws).status()).isEqualTo(200);
            plain.add(System.nanoTime() - t0);
            long t1 = System.nanoTime();
            assertThat(user.call("PUT", "/app/workspaces/" + ws, map("name", "Name" + i)).status()).isEqualTo(200);
            audited.add(System.nanoTime() - t1);
        }
        Collections.sort(plain);
        Collections.sort(audited);
        double plainMedianMs = plain.get(rounds / 2) / 1_000_000.0;
        double auditedMedianMs = audited.get(rounds / 2) / 1_000_000.0;
        System.out.printf("audit overhead: median unaudited read %.2f ms, median audited write %.2f ms%n", plainMedianMs, auditedMedianMs);

        // the written one also parses a body and edits state, so this is an upper bound on what auditing costs
        assertThat(auditedMedianMs - plainMedianMs).as("median extra time of an audited request, ms").isLessThan(10.0);
    }
}
