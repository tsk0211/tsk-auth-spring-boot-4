package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.api.AccountAccess;
import dev.tsk.auth.core.model.ApiKey;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.RestController;

import java.security.Principal;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Default {@link ApiKeyApi}. */
@RestController
public class TskApiKeyController implements ApiKeyApi {

    private final ApiKeyService service;
    private final AuthEventPublisher events;
    private final List<String> allowedScopes;

    /** @param allowedScopes when non-empty, only these scopes (and "*" only if listed) may be requested */
    public TskApiKeyController(ApiKeyService service, AuthEventPublisher events, List<String> allowedScopes) {
        this.service = service;
        this.events = events;
        this.allowedScopes = allowedScopes == null ? List.of() : List.copyOf(allowedScopes);
    }

    @Override
    public ResponseEntity<?> create(String accountId, CreateApiKeyRequest req, Principal principal,
                                    HttpServletRequest http) {
        ResponseEntity<?> guard = guard(accountId, principal);
        if (guard != null) return guard;

        for (String scope : req.getScopes()) {
            if (!allowedScopes.isEmpty() && !allowedScopes.contains(scope)) {
                return error(HttpStatus.BAD_REQUEST, "SCOPE_NOT_ALLOWED", "Scope not allowed: " + scope);
            }
        }
        ApiKeyService.CreationResult created;
        try {
            created = service.create(principal.getName(), req.getName().trim(), List.copyOf(req.getScopes()),
                    req.getValidityDays() == null ? null : Duration.ofDays(req.getValidityDays()));
        } catch (ApiKeyLimitExceededException e) {
            events.publish(AuthEvent.of(EventType.SUBSCRIPTION_LIMIT_REACHED, principal.getName(), "API_KEY",
                    http.getRemoteAddr(), http.getHeader("User-Agent"), false, Map.of("limit", "api-keys", "max", String.valueOf(e.limit()))));
            Map<String, Object> body = errorBody("API_KEY_LIMIT_REACHED",
                    "You can have at most " + e.limit() + " active API keys. Revoke one to create another.");
            body.put("limit", e.limit());
            return ResponseEntity.status(HttpStatus.CONFLICT).body(body);
        }

        ApiKey key = created.record();
        events.publish(AuthEvent.of(EventType.API_KEY_CREATED, principal.getName(), "API_KEY",
                http.getRemoteAddr(), http.getHeader("User-Agent"), true,
                Map.of("keyId", key.getId(), "name", key.getName())));

        Map<String, Object> body = view(key);
        body.put("key", created.rawKey());   // the only time it is ever shown
        body.put("message", "Copy this key now — it is shown only once and cannot be recovered.");
        return ResponseEntity.status(HttpStatus.CREATED).body(body);
    }

    @Override
    public ResponseEntity<?> list(String accountId, Principal principal) {
        ResponseEntity<?> guard = guard(accountId, principal);
        if (guard != null) return guard;
        return ResponseEntity.ok(Map.of("keys", service.listForUser(principal.getName()).stream().map(this::view).toList()));
    }

    @Override
    public ResponseEntity<?> revoke(String accountId, String keyId, Principal principal, HttpServletRequest http) {
        ResponseEntity<?> guard = guard(accountId, principal);
        if (guard != null) return guard;

        ApiKey key = service.listForUser(principal.getName()).stream()
                .filter(k -> k.getId().equals(keyId)).findFirst().orElse(null);
        if (key == null) {
            return error(HttpStatus.NOT_FOUND, "API_KEY_NOT_FOUND", "API key not found.");
        }
        if (!key.isRevoked()) {
            service.revoke(keyId, principal.getName());
            events.publish(AuthEvent.of(EventType.API_KEY_REVOKED, principal.getName(), "API_KEY",
                    http.getRemoteAddr(), http.getHeader("User-Agent"), true,
                    Map.of("keyId", key.getId(), "name", key.getName())));
        }
        return ResponseEntity.ok(Map.of("message", "API key revoked."));
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    /** The account must be the caller's own, and the caller must not be an API key. Null when both hold. */
    private static ResponseEntity<?> guard(String accountId, Principal principal) {
        switch (AccountAccess.check(accountId, principal)) {
            case UNAUTHENTICATED: return error(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "Authentication required");
            case FORBIDDEN: return error(HttpStatus.FORBIDDEN, "NOT_YOUR_ACCOUNT", "Not your account");
            default: return rejectApiKeyCallers();
        }
    }

    /** An API key may not manage API keys. Keys always carry a SCOPE_ authority (see ApiKeyAuthFilter). */
    private static ResponseEntity<?> rejectApiKeyCallers() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.getAuthorities().stream().anyMatch(a -> a.getAuthority().startsWith("SCOPE_"))) {
            return error(HttpStatus.FORBIDDEN, "API_KEY_NOT_ALLOWED",
                    "API keys cannot manage API keys. Sign in as the user.");
        }
        return null;
    }

    /** Never includes the hash. */
    private Map<String, Object> view(ApiKey k) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", k.getId());
        m.put("name", k.getName());
        m.put("displayPrefix", k.getDisplayPrefix());
        m.put("scopes", k.getScopes());
        m.put("expiresAt", k.getExpiresAt());
        m.put("lastUsedAt", k.getLastUsedAt());
        m.put("createdAt", k.getCreatedAt());
        m.put("revoked", k.isRevoked());
        return m;
    }

    private static Map<String, Object> errorBody(String code, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", false);
        body.put("code", code);
        body.put("message", message);
        return body;
    }

    private static ResponseEntity<?> error(HttpStatus status, String code, String message) {
        return ResponseEntity.status(status).body(errorBody(code, message));
    }
}
