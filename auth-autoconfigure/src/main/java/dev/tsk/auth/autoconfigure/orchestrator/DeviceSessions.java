package dev.tsk.auth.autoconfigure.orchestrator;

import dev.tsk.auth.autoconfigure.orchestrator.AuthOrchestrator.SessionView;
import dev.tsk.auth.autoconfigure.security.DeviceInfoParser;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.SessionStore;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

/** A user's signed-in devices: listing them and signing them out. */
final class DeviceSessions {

    private final SessionStore sessionStore;
    private final AfterCommitEvents events;

    DeviceSessions(SessionStore sessionStore, AfterCommitEvents events) {
        this.sessionStore = sessionStore;
        this.events = events;
    }

    void logoutAll(String userId) {
        sessionStore.revokeAllByUserId(userId);
        events.publishAfterCommit(AuthEvent.of(EventType.LOGOUT, userId, null, null, null, true));
    }

    boolean logoutSession(String sessionId, String requestingUserId) {
        Optional<AuthSessionModel> sessionOpt = sessionStore.findById(sessionId);
        if (sessionOpt.isEmpty()) return false;

        AuthSessionModel session = sessionOpt.get();
        if (!session.getUserId().equals(requestingUserId)) {
            throw new SecurityException("Cannot revoke a session that belongs to another user");
        }

        sessionStore.revokeById(sessionId);
        // A single device being signed out from the device list — not "the user logged out", which is LOGOUT.
        // deviceInfo lets the notification say which device.
        events.publishAfterCommit(AuthEvent.of(EventType.SESSION_REVOKED, requestingUserId, null, null,
                session.getDeviceInfo(), true, Map.of("sessionId", sessionId)));
        return true;
    }

    void logoutOthers(String userId, String currentSessionId) {
        sessionStore.revokeAllByUserIdExcept(userId, currentSessionId);
        events.publishAfterCommit(AuthEvent.of(EventType.OTHER_SESSIONS_REVOKED, userId, null, null, null, true));
    }

    /** H-6 fix: only active (non-revoked, non-expired) sessions — the device list must not expose session history. */
    List<SessionView> list(String userId, String currentSessionId) {
        return sessionStore.findAllByUserId(userId).stream()
                .filter(s -> !s.isInvalid())
                .map(s -> new SessionView(
                        s.getId(),
                        s.getDeviceInfo(),
                        DeviceInfoParser.toDisplayLabel(s.getDeviceInfo()),  // human-readable label
                        s.getIpAddress(),
                        s.getCreatedAt(),
                        s.getLastActiveAt() != null ? s.getLastActiveAt() : s.getCreatedAt(),
                        true,  // already filtered to active only
                        s.getId().equals(currentSessionId)
                ))
                .collect(Collectors.toList());
    }
}
