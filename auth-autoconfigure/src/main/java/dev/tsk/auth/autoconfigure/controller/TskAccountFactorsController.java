package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.event.EventPublishing;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.mfa.FactorException;
import dev.tsk.auth.core.mfa.FactorService;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.UserStore;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

import java.security.Principal;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Default {@link AccountFactorsApi}: thin HTTP layer over {@link FactorService}, which owns the rules.
 * Everything requires an authenticated caller acting on their own account.
 */
@RestController
public class TskAccountFactorsController implements AccountFactorsApi {

    private final FactorService factors;
    private final UserStore users;
    private final AuthEventPublisher events;       // null = no events
    private final ClientIpExtractor ipExtractor;   // null = raw remote address

    public TskAccountFactorsController(FactorService factors, UserStore users,
                                           AuthEventPublisher events, ClientIpExtractor ipExtractor) {
        this.factors     = factors;
        this.users       = users;
        this.events      = events;
        this.ipExtractor = ipExtractor;
    }

    @Override
    public ResponseEntity<?> list(String id, Principal principal) {
        ResponseEntity<?> denied = deny(id, principal);
        if (denied != null) return denied;
        return ResponseEntity.ok(Map.of("factors", FactorService.describe(factors.list(id))));
    }

    @Override
    public ResponseEntity<?> enroll(String id, FactorEnrollRequest body, Principal principal,
                                    HttpServletRequest request) {
        ResponseEntity<?> denied = deny(id, principal);
        if (denied != null) return denied;
        // The first factor cannot ask for a code (there is none yet). Every later one can: any active factor lets its
        // holder sign in, so a hijacked session that could add its own authenticator would keep the account after the
        // token and the session are gone. Same rule as removing a factor.
        if (!factors.activeFactors(id).isEmpty()) {
            ResponseEntity<?> stepUp = requireStepUp(id, request.getHeader(STEP_UP_HEADER));
            if (stepUp != null) return stepUp;
        }
        try {
            Map<String, String> input = new HashMap<>();
            if (body.getAddress() != null) input.put("address", body.getAddress());
            if (body.getPhone() != null) input.put("phone", body.getPhone());
            FactorService.Started started = factors.begin(id, body.getType(), body.getLabel(), input);

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("factor", FactorService.describe(List.of(started.factor())).get(0));
            out.put("setup", started.setup());
            return ResponseEntity.status(HttpStatus.CREATED).body(out);
        } catch (FactorException e) {
            if (e.getReason() == FactorException.Reason.TOO_MANY_REQUESTS) {
                audit(EventType.RATE_LIMITED, id, false, Map.of("limit", "mfa-send", "during", "enrolment"));
            }
            return failure(e);
        }
    }

    @Override
    public ResponseEntity<?> confirm(String id, String factorId, FactorConfirmRequest body, Principal principal,
                                     HttpServletRequest request) {
        ResponseEntity<?> denied = deny(id, principal);
        if (denied != null) return denied;
        try {
            FactorService.Confirmed done = factors.confirm(id, factorId, body.getProof());
            EventPublishing.publish(events, ipExtractor, request, EventType.MFA_ENROLLED, id,
                    Map.of("mfaType", done.factor().getType()));

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("factor", FactorService.describe(List.of(done.factor())).get(0));
            // Shown exactly once, and only when this confirmation created the account's set.
            if (done.backupCodes() != null) out.put("backupCodes", done.backupCodes());
            return ResponseEntity.ok(out);
        } catch (FactorException e) {
            return failure(e);
        }
    }

    @Override
    public ResponseEntity<?> remove(String id, String factorId, String stepUpCode, Principal principal,
                                    HttpServletRequest request) {
        ResponseEntity<?> denied = deny(id, principal);
        if (denied != null) return denied;

        Factor factor = factors.find(id, factorId).orElse(null);
        if (factor == null) return error(HttpStatus.NOT_FOUND, "Unknown factor");

        // Dropping a pending factor just cancels a setup; removing an active one weakens the account, so the
        // caller must show they still hold a second factor, not merely a session.
        if (factor.isActive()) {
            ResponseEntity<?> stepUp = requireStepUp(id, stepUpCode);
            if (stepUp != null) return stepUp;
        }
        try {
            factors.remove(id, factorId);
        } catch (FactorException e) {
            return failure(e);
        }
        if (factor.isActive()) {
            EventPublishing.publish(events, ipExtractor, request, EventType.MFA_REMOVED, id,
                    Map.of("mfaType", factor.getType()));
        }
        return ResponseEntity.noContent().build();
    }

    @Override
    public ResponseEntity<?> challenge(String id, String factorId, Principal principal) {
        ResponseEntity<?> denied = deny(id, principal);
        if (denied != null) return denied;
        Factor factor = factors.find(id, factorId).filter(Factor::isActive).orElse(null);
        BaseUser user = users.findById(id).orElse(null);
        if (factor == null || user == null) return error(HttpStatus.NOT_FOUND, "Unknown factor");
        try {
            return ResponseEntity.accepted().body(Map.of("challenge", factors.challenge(user, factor, null)));
        } catch (RuntimeException e) {
            return error(HttpStatus.BAD_GATEWAY, "The challenge could not be issued");
        }
    }

    @Override
    public ResponseEntity<?> backupCodes(String id, String stepUpCode, Principal principal) {
        ResponseEntity<?> denied = deny(id, principal);
        if (denied != null) return denied;
        List<String> codes = factors.backupCodes().remaining(id);
        if (codes.isEmpty()) return error(HttpStatus.NOT_FOUND, "No backup codes");
        // These codes get past the second factor. Handing them to whoever holds an access token (five minutes, and
        // stealable) would let a hijacked session read them and use them later; regenerating them already needs a code.
        ResponseEntity<?> stepUp = requireStepUp(id, stepUpCode);
        if (stepUp != null) return stepUp;
        audit(EventType.BACKUP_CODES_VIEWED, id, true, Map.of("count", String.valueOf(codes.size())));
        return ResponseEntity.ok(Map.of("codes", codes));
    }

    @Override
    public ResponseEntity<?> newBackupCodes(String id, String stepUpCode, Principal principal,
                                            HttpServletRequest request) {
        ResponseEntity<?> denied = deny(id, principal);
        if (denied != null) return denied;
        if (factors.activeFactors(id).isEmpty()) {
            return error(HttpStatus.CONFLICT, "Two-factor authentication is not enabled");
        }
        // Without this, a hijacked session could swap in codes of its own while MFA looks untouched.
        ResponseEntity<?> stepUp = requireStepUp(id, stepUpCode);
        if (stepUp != null) return stepUp;

        List<String> codes = factors.backupCodes().generate(id);
        EventPublishing.publish(events, ipExtractor, request, EventType.BACKUP_CODES_REGENERATED, id, Map.of());
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("codes", codes));
    }

    // ── helpers ──────────────────────────────────────────────────────────────────

    /** 401 without a caller, 403 when the path id is not the caller's own; null when allowed. */
    private static ResponseEntity<?> deny(String id, Principal principal) {
        return AccountOwnership.deny(id, principal);
    }

    private void audit(EventType type, String userId, boolean success, Map<String, String> metadata) {
        EventPublishing.publish(events, ipExtractor, EventPublishing.currentRequest(), type, userId, "local", success, metadata);
    }

    /** null when the step-up code (any active factor, or a backup code) checks out. */
    private ResponseEntity<?> requireStepUp(String userId, String code) {
        if (code == null || code.isBlank()) {
            return error(HttpStatus.BAD_REQUEST, "Send a current factor code or a backup code in the "
                    + STEP_UP_HEADER + " header");
        }
        BaseUser user = users.findById(userId).orElse(null);
        if (user == null || !factors.verifyAny(user, code.trim())) {
            audit(EventType.STEP_UP_FAILED, userId, false, Map.of("for", "second-factor action"));
            return error(HttpStatus.UNAUTHORIZED, "Invalid code");
        }
        return null;
    }

    private static ResponseEntity<?> failure(FactorException e) {
        HttpStatus status = switch (e.getReason()) {
            case UNSUPPORTED_TYPE, INVALID_PROOF -> HttpStatus.BAD_REQUEST;
            case NOT_FOUND -> HttpStatus.NOT_FOUND;
            case EXPIRED -> HttpStatus.GONE;
            case INVALID_STATE -> HttpStatus.CONFLICT;
            case TOO_MANY_REQUESTS -> HttpStatus.TOO_MANY_REQUESTS;
        };
        return error(status, e.getMessage());
    }

    private static ResponseEntity<?> error(HttpStatus status, String message) {
        return ResponseEntity.status(status).body(Map.of("success", false, "message", message));
    }
}
