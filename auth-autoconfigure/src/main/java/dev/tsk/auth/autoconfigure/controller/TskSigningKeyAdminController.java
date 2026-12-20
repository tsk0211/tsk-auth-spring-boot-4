package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.crypto.KeyGenerationService;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.model.AuthNotification;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.NotificationPort;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import dev.tsk.auth.spring.authorize.Authorize;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Manual signing-key rotation.
 *
 * <pre>
 * POST /admin/signingkeys {"type":"ACCESS"}    — RS256 key that signs access tokens
 * POST /admin/signingkeys {"type":"REFRESH"}   — RS256 key that signs refresh tokens
 * POST /admin/signingkeys {"type":"COOKIE"}    — AES256 key that encrypts the refresh cookie
 * </pre>
 *
 * Rotation marks the current ACTIVE key RETIRING and generates a new ACTIVE one. Tokens already
 * signed with the old {@code kid} keep validating — RETIRING keys stay in the cache and in the
 * JWKS document — so this is a zero-downtime operation whose drain window is one token lifetime.
 * This rotates SIGNING KEYS, which is deployment-wide; it is unrelated to per-user refresh-token
 * rotation, which happens automatically on every {@code POST /sessions/{id}/tokens} call (see
 * AuthOrchestrator#refresh and RefreshTokenReuseDetector).
 *
 * <b>Who may call it.</b> Two gates. The path sits under {@code /admin/**}, so the module's
 * security chain already requires {@code identity:user-read}; {@code @Authorize("system:config")}
 * then applies the real check through the PolicyEngine. With the built-in seed that resolves to
 * OWNER and ADMIN only — ADMIN holds every permission except {@code identity:admin-delete} and
 * {@code system:ownership}. It is expressed as a permission rather than a hardcoded role check so a
 * deployment that defines its own platform-admin role can grant {@code system:config} to it without
 * patching this class.
 *
 * <b>Audit and notification.</b> Every successful rotation publishes a
 * {@link EventType#SIGNING_KEY_ROTATED} event (actor, key type, old and new kid, client IP) and
 * pushes a notification to every principal holding a GLOBAL-scope role that grants
 * {@code system:config} — i.e. everyone who could have performed it, including the actor. Rotating
 * a signing key is exactly the action an attacker with admin access would take, so it must never be
 * possible to do it quietly. Neither the audit publish nor the notification fan-out can fail the
 * rotation: the key is already rotated by then, and reporting failure would be a lie that invites a
 * damaging retry.
 */
@RestController
public class TskSigningKeyAdminController implements SigningKeyAdminApi {

    private static final Logger log = LoggerFactory.getLogger(TskSigningKeyAdminController.class);

    /** Exact, case-insensitive membership — see the guard in {@link #rotate}. */
    private static final Set<String> ALLOWED_TYPES = Set.of("ACCESS", "REFRESH", "COOKIE");

    /** The permission that authorizes rotation, and therefore also defines who gets told about it. */
    static final Permission ROTATE_PERMISSION = new Permission("system", "config");

    private final KeyGenerationService keyService;
    private final AuthEventPublisher events;
    private final RelationshipPort relationshipPort;
    private final RolePermissionPort rolePermissionPort;
    private final NotificationPort notificationPort;
    private final ClientIpExtractor ipExtractor;

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }

    public TskSigningKeyAdminController(KeyGenerationService keyService,
                                 AuthEventPublisher events,
                                 RelationshipPort relationshipPort,
                                 RolePermissionPort rolePermissionPort,
                                 NotificationPort notificationPort,
                                 ClientIpExtractor ipExtractor) {
        this.keyService = keyService;
        this.events = events;
        this.relationshipPort = relationshipPort;
        this.rolePermissionPort = rolePermissionPort;
        this.notificationPort = notificationPort;
        this.ipExtractor = ipExtractor;
    }

    /** The web-facing entry: the key type comes in the body. The permission check lives here. */
    @Override
    @Authorize("system:config")
    public ResponseEntity<?> rotate(RotateRequest req, Authentication authentication, HttpServletRequest request) {
        ResponseEntity<?> done = rotate(req == null ? null : req.getType(), authentication, request);
        // A new signing key was created: 201 (a bad type stays the 400 it was).
        return done.getStatusCode().is2xxSuccessful()
                ? ResponseEntity.status(org.springframework.http.HttpStatus.CREATED).body(done.getBody())
                : done;
    }

    ResponseEntity<?> rotate(String type, Authentication authentication, HttpServletRequest request) {
        // Set membership, not substring containment. "ACCESS,REFRESH,COOKIE".contains(type) accepted
        // any substring of that string — "S", "CE", even "SS,RE" — and KeyGenerationService.rotate
        // does not validate the type either, so a bogus value silently generated and persisted a
        // junk signing key row rather than being rejected.
        String keyType = type == null ? "" : type.toUpperCase(Locale.ROOT);
        if (!ALLOWED_TYPES.contains(keyType)) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "type must be one of: ACCESS, REFRESH, COOKIE"));
        }

        String actor = authentication != null ? authentication.getName() : null;
        String previousKid = keyService.activeKidFor(keyType);

        String newKid = keyService.rotate(keyType);

        recordRotation(actor, keyType, previousKid, newKid, request);

        return ResponseEntity.ok(Map.of(
                "rotated", keyType,
                "previousKid", previousKid == null ? "" : previousKid,
                "newKid", newKid,
                "message", "Old key marked RETIRING. Tokens signed with the old kid remain valid until they expire."
        ));
    }

    // ── Audit + notification ─────────────────────────────────────────────────────

    /**
     * Best-effort: the rotation has already happened and is irreversible, so a failure to record or
     * announce it must be logged loudly rather than surfaced as a failed request.
     */
    private void recordRotation(String actor, String keyType, String previousKid, String newKid,
                                HttpServletRequest request) {
        Map<String, String> metadata = new LinkedHashMap<>();
        metadata.put("keyType", keyType);
        metadata.put("newKid", newKid);
        metadata.put("previousKid", previousKid == null ? "" : previousKid);
        metadata.put("rotatedBy", actor == null ? "" : actor);

        String ip = null;
        try {
            ip = ipExtractor.extract(request);
        } catch (RuntimeException e) {
            log.debug("[tsk-auth] Could not extract client IP for key-rotation audit", e);
        }

        try {
            events.publish(AuthEvent.of(EventType.SIGNING_KEY_ROTATED, actor, "ADMIN",
                    ip, null, true, metadata));
        } catch (RuntimeException e) {
            log.error("[tsk-auth] Signing key {} rotated to kid={} by {}, but the audit event FAILED to publish",
                    keyType, newKid, actor, e);
        }

        try {
            notifyPlatformAdmins(actor, keyType, newKid, previousKid);
        } catch (RuntimeException e) {
            log.error("[tsk-auth] Signing key {} rotated to kid={} by {}, but admin notification FAILED",
                    keyType, newKid, actor, e);
        }
    }

    private void notifyPlatformAdmins(String actor, String keyType, String newKid, String previousKid) {
        if (notificationPort == null) {
            return; // auth-notifications not on the classpath — audit event still fired above
        }
        Set<String> recipients = platformAdminUserIds();
        if (recipients.isEmpty()) {
            log.warn("[tsk-auth] Signing key {} rotated but no GLOBAL holder of {} was found to notify",
                    keyType, ROTATE_PERMISSION);
            return;
        }

        String message = "Signing key rotated: " + keyType + " (new kid " + newKid + ")"
                + (actor == null ? "" : " by " + actor);
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("keyType", keyType);
        metadata.put("newKid", newKid);
        metadata.put("previousKid", previousKid == null ? "" : previousKid);
        metadata.put("rotatedBy", actor == null ? "" : actor);

        // One eventId per rotation, suffixed per recipient: NotificationPort.store is idempotent on
        // eventId, so a shared id would deliver to the first admin only.
        String rotationId = ids.generator().generate(dev.tsk.auth.core.id.IdSpecs.KEY_ROTATION);
        for (String userId : recipients) {
            AuthNotification notification = new AuthNotification();
            notification.setEventId(rotationId + ":" + userId);
            notification.setUserId(userId);
            notification.setEventType(EventType.SIGNING_KEY_ROTATED.name());
            notification.setMessage(message);
            notification.setMetadata(metadata);
            notification.setRead(false);
            notification.setCreatedAt(Instant.now());
            notificationPort.store(notification);
        }
    }

    /**
     * Everyone holding a GLOBAL-scope, ACTIVE, ALLOW relationship whose role grants
     * {@code system:config} — derived from the permission model rather than a hardcoded
     * {OWNER, ADMIN} list, so a custom platform-admin role is included automatically and a role
     * that has had the permission taken away stops being notified.
     */
    private Set<String> platformAdminUserIds() {
        Set<String> userIds = new LinkedHashSet<>();
        for (String role : rolePermissionPort.allRoles()) {
            if (!grantsRotatePermission(role)) {
                continue;
            }
            for (Relationship r : relationshipPort.findByResourceAndRole(ResourceRef.global(), role)) {
                if (r.isActive() && !r.isDeny()) {
                    userIds.add(r.subject().principalId());
                }
            }
        }
        return userIds;
    }

    private boolean grantsRotatePermission(String role) {
        for (Permission p : rolePermissionPort.permissionsForRole(role)) {
            if (p.matches(ROTATE_PERMISSION)) {
                return true;
            }
        }
        return false;
    }
}
