package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy;
import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.audit.AuditDetail;
import dev.tsk.auth.core.authz.engine.DelegationGuard;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.UserStore;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;

import dev.tsk.auth.core.lock.AccountLock;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Suspending, restoring and deleting a user for {@link TskAdminUserController}. Each also ends the user's sessions. */
final class AdminAccountActions {

    private final UserStore userStore;
    private final RelationshipPort relationshipPort;
    private final SessionStore sessionStore;
    private final DelegationGuard delegationGuard;
    private final AuthEventPublisher events;
    private final AdminRankRules rank;
    private final AdminUserViews views;
    private final AdminResponses responses;
    /** Voids live access tokens when a user is suspended or deleted. Set by the auto-configuration; inert when unwired. */
    private TokenCutoffPolicy tokenCutoff = TokenCutoffPolicy.off();
    private AccountLock accountLock;

    AdminAccountActions(UserStore userStore, RelationshipPort relationshipPort, SessionStore sessionStore,
                        DelegationGuard delegationGuard, AuthEventPublisher events, AdminRankRules rank,
                        AdminUserViews views, AdminResponses responses) {
        this.userStore = userStore;
        this.relationshipPort = relationshipPort;
        this.sessionStore = sessionStore;
        this.delegationGuard = delegationGuard;
        this.events = events;
        this.rank = rank;
        this.views = views;
        this.responses = responses;
    }

    void setTokenCutoffPolicy(TokenCutoffPolicy policy) { this.tokenCutoff = policy; }

    /** Unlocks a locked account set back to ACTIVE, clearing its failure count. Null: only the status changes. */
    void setAccountLock(AccountLock lock) { this.accountLock = lock; }

    ResponseEntity<?> setStatus(String id, AdminUserApi.StatusRequest req, Authentication auth) {
        BaseUser target = userStore.findById(id).orElse(null);
        if (target == null) return AdminResponses.notFound();
        if (AdminRankRules.isSelf(id, auth)) return responses.deny("setStatus", id, auth, "You cannot change your own status");
        if (rank.isPlatformOwner(id)) return responses.deny("setStatus", id, auth, AdminRankRules.OWNER_UNTOUCHABLE);

        String status = req.getStatus() == null ? "" : req.getStatus().trim().toUpperCase(Locale.ROOT);
        if (!status.equals("ACTIVE") && !status.equals("SUSPENDED")) {
            return AdminResponses.badRequest("status must be ACTIVE or SUSPENDED");
        }

        String statusActor = auth != null ? auth.getName() : null;
        // Same delegation boundary as granting/revoking relationships: changing the status of a
        // principal whose role(s) the actor could not themselves grant or revoke would let a
        // narrowly-scoped admin (e.g. one holding only identity:user-disable) suspend — and mass
        // session-revoke — a user outside their own reach, OWNER included.
        if (statusActor == null) return responses.deny("setStatus", id, auth, "You cannot change this user's status");
        for (Relationship r : relationshipPort.findBySubject(PrincipalRef.user(id))) {
            if (!delegationGuard.canDelegate(PrincipalRef.user(statusActor), r.role(), r.resource())) {
                return responses.deny("setStatus", id, auth, "You cannot change the status of a user whose access exceeds your own effective access");
            }
        }

        // Suspending (or restoring) is done to someone below you, never to a peer: an ADMIN cannot suspend another ADMIN.
        if (rank.hasGlobalStanding(id) && !rank.outranks(statusActor, id)) return responses.deny("setStatus", id, auth, AdminRankRules.notAbove("change the status of"));

        String statusBefore = target.getStatus();
        if (status.equals("ACTIVE") && accountLock != null) accountLock.unlock(id);   // no-op unless it was locked
        target.setStatus(status);
        target.setUpdatedAt(Instant.now());
        userStore.save(target);

        if (status.equals("SUSPENDED")) {
            sessionStore.revokeAllByUserId(id);
            tokenCutoff.revokeAllTokens(id);   // a suspended user's live access token must stop working now, not at expiry
        }

        String actor = auth != null ? auth.getName() : null;
        EventType evt = status.equals("SUSPENDED") ? EventType.USER_SUSPENDED : EventType.USER_RESTORED;
        events.publish(AuthEvent.of(evt, id, "ADMIN", null, null, true,
                Map.of("by", actor == null ? "" : actor))
                .withDetail(new AuditDetail(actor, null, null, "user", id, null,
                        List.of(new AuditChange("status", statusBefore, status)))));

        return ResponseEntity.ok(views.toDto(userStore.findById(id).orElse(target)));
    }

    ResponseEntity<?> delete(String id, Authentication auth) {
        BaseUser target = userStore.findById(id).orElse(null);
        if (target == null) return AdminResponses.notFound();
        if (AdminRankRules.isSelf(id, auth)) return responses.deny("deleteUser", id, auth, "You cannot delete your own account");

        if (rank.isPlatformOwner(id)) return responses.deny("deleteUser", id, auth, AdminRankRules.OWNER_UNTOUCHABLE);
        // Deleting is the most destructive thing one user can do to another, so the actor must be strictly above the target:
        // a peer (the same level of access) cannot delete a peer. A Project Manager cannot delete another Project Manager,
        // an ADMIN cannot delete another ADMIN, and nobody can delete someone whose access is greater or merely different.
        if (!rank.outranks(auth != null ? auth.getName() : null, id)) return responses.deny("deleteUser", id, auth, AdminRankRules.NOT_ABOVE_TARGET);

        String statusBefore = target.getStatus();
        target.setStatus("DELETED");
        target.setUpdatedAt(Instant.now());
        userStore.save(target);
        sessionStore.revokeAllByUserId(id);
        tokenCutoff.revokeAllTokens(id);

        String actor = auth != null ? auth.getName() : null;
        events.publish(AuthEvent.of(EventType.USER_DELETED, id, "ADMIN", null, null, true,
                Map.of("by", actor == null ? "" : actor))
                .withDetail(new AuditDetail(actor, null, null, "user", id, null,
                        List.of(new AuditChange("status", statusBefore, "DELETED")))));

        return ResponseEntity.ok(Map.of("success", true, "message", "User deleted"));
    }
}
