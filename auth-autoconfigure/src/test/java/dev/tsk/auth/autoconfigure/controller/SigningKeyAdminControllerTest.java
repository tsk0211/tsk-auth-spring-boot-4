package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.crypto.KeyGenerationService;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.model.AuthNotification;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.NotificationPort;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class TskSigningKeyAdminControllerTest {

    // ── Fakes ────────────────────────────────────────────────────────────────────

    /** Subclasses the real service so we exercise the controller's contract with it, not a mock's. */
    static class FakeKeyService extends KeyGenerationService {
        final Map<String, String> activeKids = new HashMap<>();
        final List<String> rotated = new ArrayList<>();
        RuntimeException failWith;

        FakeKeyService() {
            super(null, null);
            activeKids.put("ACCESS", "kid-access-1");
            activeKids.put("REFRESH", "kid-refresh-1");
            activeKids.put("COOKIE", "kid-cookie-1");
        }

        @Override public String activeKidFor(String keyType) { return activeKids.get(keyType); }

        @Override public String rotate(String keyType) {
            if (failWith != null) throw failWith;
            rotated.add(keyType);
            String newKid = "kid-" + keyType.toLowerCase() + "-2";
            activeKids.put(keyType, newKid);
            return newKid;
        }
    }

    static class RecordingEventPublisher implements AuthEventPublisher {
        final List<AuthEvent> published = new ArrayList<>();
        RuntimeException failWith;
        @Override public void publish(AuthEvent event) {
            if (failWith != null) throw failWith;
            published.add(event);
        }
    }

    static class RecordingNotificationPort implements NotificationPort {
        final List<AuthNotification> stored = new ArrayList<>();
        RuntimeException failWith;
        @Override public void store(AuthNotification n) {
            if (failWith != null) throw failWith;
            stored.add(n);
        }
        @Override public List<AuthNotification> getUserNotifications(String u, Boolean r, int l, int o) { return List.of(); }
        @Override public List<AuthNotification> getPlatformNotifications(int l, int o) { return List.of(); }
        @Override public boolean markAsRead(String id, String userId) { return false; }
        @Override public int markAllAsRead(String userId) { return 0; }
        @Override public long countUnread(String userId) { return 0; }
    }

    static class FakeRelationshipPort implements RelationshipPort {
        final Map<String, Set<Relationship>> byResourceAndRole = new HashMap<>();
        void seedGlobal(String role, String userId, String effect, String status) {
            byResourceAndRole.computeIfAbsent(role, k -> new LinkedHashSet<>())
                    .add(new Relationship("rel-" + role + "-" + userId, PrincipalRef.user(userId),
                            ResourceRef.global(), role, Instant.now(), "test", effect, status));
        }
        void seedGlobal(String role, String userId) {
            seedGlobal(role, userId, Relationship.EFFECT_ALLOW, Relationship.STATUS_ACTIVE);
        }
        @Override public Set<Relationship> findBySubject(PrincipalRef s) { return Set.of(); }
        @Override public Set<Relationship> findBySubjectAndResource(PrincipalRef s, ResourceRef r) { return Set.of(); }
        @Override public Set<Relationship> findByResourceAndRole(ResourceRef resource, String role) {
            return resource.isGlobal() ? byResourceAndRole.getOrDefault(role, Set.of()) : Set.of();
        }
        @Override public Relationship grant(PrincipalRef s, ResourceRef r, String role, String by) { return null; }
        @Override public void revoke(String id) { }
    }

    static class FakeRolePermissionPort implements RolePermissionPort {
        final Map<String, Set<Permission>> perms = new HashMap<>();
        void define(String role, Permission... p) { perms.put(role, Set.of(p)); }
        @Override public Set<String> allRoles() { return perms.keySet(); }
        @Override public Set<Permission> allPermissions() { return Set.of(); }
        @Override public Set<Permission> permissionsForRole(String role) { return perms.getOrDefault(role, Set.of()); }
        @Override public void defineRole(String role) { }
        @Override public void assign(String role, Permission p) { }
        @Override public void revoke(String role, Permission p) { }
    }

    // ── Fixture ──────────────────────────────────────────────────────────────────

    private FakeKeyService keyService;
    private RecordingEventPublisher events;
    private RecordingNotificationPort notifications;
    private FakeRelationshipPort relationships;
    private FakeRolePermissionPort rolePerms;
    private TskSigningKeyAdminController controller;

    private final Authentication owner =
            new UsernamePasswordAuthenticationToken("U-owner", null, List.of());
    private final MockHttpServletRequest request = new MockHttpServletRequest();

    @BeforeEach
    void setUp() {
        keyService = new FakeKeyService();
        events = new RecordingEventPublisher();
        notifications = new RecordingNotificationPort();
        relationships = new FakeRelationshipPort();
        rolePerms = new FakeRolePermissionPort();

        // Mirrors the V1 seed: OWNER and ADMIN both hold system:config; USER does not.
        rolePerms.define("OWNER", new Permission("system", "config"), new Permission("system", "ownership"));
        rolePerms.define("ADMIN", new Permission("system", "config"));
        rolePerms.define("USER", new Permission("account", "read"));

        request.setRemoteAddr("10.1.2.3");
        controller = newController();
    }

    private TskSigningKeyAdminController newController() {
        return new TskSigningKeyAdminController(keyService, events, relationships, rolePerms, notifications,
                new ClientIpExtractor(false, "X-Forwarded-For", List.of()));
    }

    // ── Input validation ─────────────────────────────────────────────────────────

    @Test
    void rejectsATypeThatIsMerelyASubstringOfTheAllowedList() {
        // Regression: the guard was "ACCESS,REFRESH,COOKIE".contains(type), which accepted these
        // and passed them to a rotate() that persists a junk signing key without validating either.
        for (String bogus : List.of("S", "CE", "SS,RE", "ACCESS,REFRESH", "")) {
            ResponseEntity<?> response = controller.rotate(bogus, owner, request);
            assertThat(response.getStatusCode()).as("type=%s", bogus).isEqualTo(HttpStatus.BAD_REQUEST);
        }
        assertThat(keyService.rotated).isEmpty();
        assertThat(events.published).isEmpty();
    }

    @Test
    void acceptsTheThreeRealTypesCaseInsensitively() {
        assertThat(controller.rotate("access", owner, request).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(controller.rotate("REFRESH", owner, request).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(controller.rotate("Cookie", owner, request).getStatusCode()).isEqualTo(HttpStatus.OK);

        assertThat(keyService.rotated).containsExactly("ACCESS", "REFRESH", "COOKIE");
    }

    @Test
    void nullTypeIsRejectedRatherThanThrowing() {
        assertThat(controller.rotate((String) null, owner, request).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    // ── Audit ────────────────────────────────────────────────────────────────────

    @Test
    void successfulRotationIsAudited_withActorKeyTypeAndBothKids() {
        controller.rotate("ACCESS", owner, request);

        assertThat(events.published).hasSize(1);
        AuthEvent event = events.published.get(0);
        assertThat(event.type()).isEqualTo(EventType.SIGNING_KEY_ROTATED);
        assertThat(event.userId()).isEqualTo("U-owner");
        assertThat(event.success()).isTrue();
        assertThat(event.ipAddress()).isEqualTo("10.1.2.3");
        assertThat(event.metadata())
                .containsEntry("keyType", "ACCESS")
                .containsEntry("previousKid", "kid-access-1")
                .containsEntry("newKid", "kid-access-2")
                .containsEntry("rotatedBy", "U-owner");
    }

    @Test
    void responseReportsBothKidsSoTheCallerCanCorrelateWithJwks() {
        ResponseEntity<?> response = controller.rotate("ACCESS", owner, request);

        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) response.getBody();
        assertThat(body).containsEntry("rotated", "ACCESS")
                .containsEntry("previousKid", "kid-access-1")
                .containsEntry("newKid", "kid-access-2");
    }

    // ── Notification fan-out ─────────────────────────────────────────────────────

    @Test
    void everyGlobalHolderOfTheRotatePermissionIsNotified() {
        relationships.seedGlobal("OWNER", "U-owner");
        relationships.seedGlobal("ADMIN", "U-admin1");
        relationships.seedGlobal("ADMIN", "U-admin2");
        relationships.seedGlobal("USER", "U-regular");

        controller.rotate("ACCESS", owner, request);

        assertThat(notifications.stored).extracting(AuthNotification::getUserId)
                .containsExactlyInAnyOrder("U-owner", "U-admin1", "U-admin2");
        assertThat(notifications.stored).allSatisfy(n -> {
            assertThat(n.getEventType()).isEqualTo(EventType.SIGNING_KEY_ROTATED.name());
            assertThat(n.getMessage()).contains("ACCESS").contains("kid-access-2");
            assertThat(n.isRead()).isFalse();
        });
    }

    @Test
    void eachRecipientGetsADistinctEventId_soIdempotentStoresDoNotSwallowTheFanOut() {
        relationships.seedGlobal("ADMIN", "U-admin1");
        relationships.seedGlobal("ADMIN", "U-admin2");

        controller.rotate("ACCESS", owner, request);

        // NotificationPort.store dedupes on eventId; a shared id would deliver to one admin only.
        assertThat(notifications.stored).extracting(AuthNotification::getEventId).doesNotHaveDuplicates();
    }

    @Test
    void theActorIsNotifiedToo_soARogueAdminCannotRotateQuietly() {
        relationships.seedGlobal("OWNER", "U-owner");

        controller.rotate("REFRESH", owner, request);

        assertThat(notifications.stored).extracting(AuthNotification::getUserId).contains("U-owner");
    }

    @Test
    void deniedAndRevokedRelationshipsDoNotReceiveNotifications() {
        relationships.seedGlobal("ADMIN", "U-denied", Relationship.EFFECT_DENY, Relationship.STATUS_ACTIVE);
        relationships.seedGlobal("ADMIN", "U-revoked", Relationship.EFFECT_ALLOW, Relationship.STATUS_REVOKED);
        relationships.seedGlobal("ADMIN", "U-real");

        controller.rotate("ACCESS", owner, request);

        assertThat(notifications.stored).extracting(AuthNotification::getUserId).containsExactly("U-real");
    }

    @Test
    void aCustomRoleGrantingSystemConfigIsNotified_notJustOwnerAndAdmin() {
        // Recipients are derived from the permission model, not a hardcoded {OWNER, ADMIN} list.
        rolePerms.define("PLATFORM_SRE", new Permission("system", "config"));
        relationships.seedGlobal("PLATFORM_SRE", "U-sre");

        controller.rotate("ACCESS", owner, request);

        assertThat(notifications.stored).extracting(AuthNotification::getUserId).contains("U-sre");
    }

    @Test
    void wildcardPermissionRoleCountsAsAHolder() {
        rolePerms.define("SUPERUSER", new Permission("system", "*"));
        relationships.seedGlobal("SUPERUSER", "U-super");

        controller.rotate("ACCESS", owner, request);

        assertThat(notifications.stored).extracting(AuthNotification::getUserId).contains("U-super");
    }

    // ── Rotation must not be undone by bookkeeping failures ──────────────────────

    @Test
    void rotationStillSucceedsWhenTheAuditPublishFails() {
        relationships.seedGlobal("ADMIN", "U-admin1");
        events.failWith = new IllegalStateException("kafka down");

        ResponseEntity<?> response = controller.rotate("ACCESS", owner, request);

        // The key is already rotated and it is irreversible — reporting failure would invite a
        // retry that rotates a second time.
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(keyService.rotated).containsExactly("ACCESS");
        assertThat(notifications.stored).hasSize(1);   // fan-out still attempted
    }

    @Test
    void rotationStillSucceedsWhenNotificationFails() {
        relationships.seedGlobal("ADMIN", "U-admin1");
        notifications.failWith = new IllegalStateException("notification store down");

        ResponseEntity<?> response = controller.rotate("ACCESS", owner, request);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(events.published).hasSize(1);       // audit still recorded
    }

    @Test
    void worksWithoutTheNotificationsModuleOnTheClasspath() {
        TskSigningKeyAdminController noNotifications = new TskSigningKeyAdminController(
                keyService, events, relationships, rolePerms, null,
                new ClientIpExtractor(false, "X-Forwarded-For", List.of()));

        ResponseEntity<?> response = noNotifications.rotate("ACCESS", owner, request);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(events.published).hasSize(1);       // audit is not optional
    }

    @Test
    void unauthenticatedActorIsRecordedRatherThanCrashing() {
        // The aspect denies before this in production; the controller must still not NPE if reached.
        ResponseEntity<?> response = controller.rotate("ACCESS", null, request);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(events.published.get(0).metadata()).containsEntry("rotatedBy", "");
    }

    @Test
    void aFailedRotationIsNotAuditedAsSuccess() {
        keyService.failWith = new IllegalStateException("keystore unavailable");

        try {
            controller.rotate("ACCESS", owner, request);
        } catch (RuntimeException expected) {
            // propagates to the error handler
        }

        assertThat(events.published).isEmpty();
        assertThat(notifications.stored).isEmpty();
    }

    @Test
    void authorizeAnnotationIsPresentOnRotate() throws Exception {
        // The permission gate is the whole access-control story for this endpoint; losing the
        // annotation in a refactor would silently leave only the coarse /admin/** URL rule.
        var method = TskSigningKeyAdminController.class.getMethod(
                "rotate", SigningKeyAdminApi.RotateRequest.class, Authentication.class, jakarta.servlet.http.HttpServletRequest.class);
        var authorize = method.getAnnotation(dev.tsk.auth.spring.authorize.Authorize.class);

        assertThat(authorize).isNotNull();
        assertThat(authorize.value()).isEqualTo("system:config");
        assertThat(TskSigningKeyAdminController.ROTATE_PERMISSION).isEqualTo(new Permission("system", "config"));
    }

    @Test
    void creatingASigningKeyThroughTheApiIs201AndAMissingTypeIs400() {
        ResponseEntity<?> created = controller.rotate(new SigningKeyAdminApi.RotateRequest("access"), owner, request);
        assertThat(created.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        assertThat(keyService.rotated).containsExactly("ACCESS");

        assertThat(controller.rotate(new SigningKeyAdminApi.RotateRequest("bogus"), owner, request).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(controller.rotate((SigningKeyAdminApi.RotateRequest) null, owner, request).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(keyService.rotated).hasSize(1);
    }
}
