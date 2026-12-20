package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;

import java.util.LinkedHashMap;
import java.util.Map;

/** The admin API's error answers. A refusal is recorded before it goes out. */
final class AdminResponses {

    private final AuthEventPublisher events;

    AdminResponses(AuthEventPublisher events) {
        this.events = events;
    }

    static ResponseEntity<?> notFound() {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("success", false, "message", "User not found"));
    }

    /**
     * A refusal of an administrative action, recorded before the answer goes out: who tried what on whom, and why it was
     * refused. (A refused attempt to delete or lock out an administrator is exactly what an audit trail is for.)
     */
    ResponseEntity<?> deny(String action, String targetId, Authentication auth, String message) {
        Map<String, String> meta = new LinkedHashMap<>();
        meta.put("action", action);
        meta.put("by", auth != null && auth.getName() != null ? auth.getName() : "");
        meta.put("reason", message);
        events.publish(AuthEvent.of(EventType.ADMIN_ACTION_DENIED, targetId, "ADMIN", null, null, false, meta));
        return forbidden(message);
    }

    static ResponseEntity<?> forbidden(String msg) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("success", false, "message", msg));
    }

    static ResponseEntity<?> badRequest(String msg) {
        return ResponseEntity.badRequest().body(Map.of("success", false, "message", msg));
    }
}
