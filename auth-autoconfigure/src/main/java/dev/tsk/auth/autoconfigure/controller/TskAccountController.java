package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.autoconfigure.event.EventPublishing;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.RestController;

import java.security.Principal;
import java.time.Instant;
import java.util.Map;

/**
 * Default {@link AccountApi}: the signed-in user's profile and credentials. Every route first checks that the
 * path id is the caller's own (see {@link AccountOwnership}). Principal.getName() is the user id (the JWT "sub"
 * claim, set by JwtAuthFilter).
 */
@RestController
public class TskAccountController implements AccountApi {

    private final UserStore       userStore;
    private final CredentialStore credentialStore;
    private final AuthorizationResolver authz;
    private final AuthEventPublisher events;          // null = no events (older constructor)
    private final ClientIpExtractor ipExtractor;      // null = use the raw remote address

    private final dev.tsk.auth.core.util.AuthCookies cookies;
    private final dev.tsk.auth.core.account.SignInMethods signInMethods;
    private final AccountProfiles profiles;
    private final AccountStepUp   stepUp;

    private final PasswordEncoder encoder;

    public TskAccountController(UserStore userStore, CredentialStore credentialStore, AuthorizationResolver authz,
                                    dev.tsk.auth.core.util.AuthCookies cookies,
                                    dev.tsk.auth.core.account.SignInMethods signInMethods) {
        this(userStore, credentialStore, authz, cookies, signInMethods, null, null);
    }

    public TskAccountController(UserStore userStore, CredentialStore credentialStore, AuthorizationResolver authz,
                                    dev.tsk.auth.core.util.AuthCookies cookies,
                                    dev.tsk.auth.core.account.SignInMethods signInMethods,
                                    AuthEventPublisher events, ClientIpExtractor ipExtractor) {
        this(userStore, credentialStore, authz, cookies, signInMethods, events, ipExtractor, new BCryptPasswordEncoder(12));
    }

    public TskAccountController(UserStore userStore, CredentialStore credentialStore, AuthorizationResolver authz,
                                    dev.tsk.auth.core.util.AuthCookies cookies,
                                    dev.tsk.auth.core.account.SignInMethods signInMethods,
                                    AuthEventPublisher events, ClientIpExtractor ipExtractor,
                                    PasswordEncoder encoder) {
        this.encoder         = java.util.Objects.requireNonNull(encoder, "encoder");
        this.cookies         = cookies;
        this.signInMethods   = signInMethods;
        this.userStore       = userStore;
        this.credentialStore = credentialStore;
        this.authz           = authz;
        this.events          = events;
        this.ipExtractor     = ipExtractor;
        this.profiles        = new AccountProfiles(userStore, authz, signInMethods);
        this.stepUp          = new AccountStepUp(userStore, credentialStore, encoder, events, ipExtractor);
    }

    public void setUserFieldBinder(dev.tsk.auth.autoconfigure.user.UserFieldBinder fieldBinder) {
        profiles.setUserFieldBinder(fieldBinder);
    }

    // Optional collaborators for the sensitive actions below; each is null when the matching module is absent.
    private dev.tsk.auth.core.port.SessionStore sessionStore;
    private dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy tokenCutoff =
            dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy.off();

    public void setSessionStore(dev.tsk.auth.core.port.SessionStore sessionStore) { this.sessionStore = sessionStore; }
    /** A supplier, because the second-factor service is created by another auto-configuration. */
    public void setFactorService(java.util.function.Supplier<dev.tsk.auth.core.mfa.FactorService> factorService) {
        stepUp.setFactorService(factorService != null ? factorService : () -> null);
    }
    public void setAttemptTracker(dev.tsk.auth.core.port.AttemptTracker attempts) { stepUp.setAttemptTracker(attempts); }
    public void setTokenCutoffPolicy(dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy policy) {
        this.tokenCutoff = policy != null ? policy : dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy.off();
    }

    private void emit(HttpServletRequest request, EventType type, String userId, Map<String, String> metadata) {
        EventPublishing.publish(events, ipExtractor, request, type, userId, metadata);
    }

    // ── GET /accounts/{id} ────────────────────────────────────────────────────

    @Override
    public ResponseEntity<?> get(String id, Principal principal) {
        ResponseEntity<?> denied = AccountOwnership.deny(id, principal);
        if (denied != null) return denied;
        BaseUser user = userStore.findById(id).orElse(null);
        if (user == null) return notFound();
        return ResponseEntity.ok(profiles.view(user));
    }

    // ── PATCH /accounts/{id} ──────────────────────────────────────────────────

    @Override
    public ResponseEntity<?> update(String id, UpdateProfileRequest req, Principal principal, HttpServletRequest request) {
        ResponseEntity<?> denied = AccountOwnership.deny(id, principal);
        if (denied != null) return denied;
        BaseUser user = userStore.findById(id).orElse(null);
        if (user == null) return notFound();

        java.util.List<String> changedFields = new java.util.ArrayList<>();
        ResponseEntity<?> invalid = profiles.apply(user, req, changedFields);
        if (invalid != null) return invalid;

        user.setUpdatedAt(Instant.now());
        BaseUser saved = userStore.save(user);
        if (!changedFields.isEmpty()) {
            emit(request, EventType.PROFILE_CHANGED, saved.getId(), Map.of("fields", String.join(",", changedFields)));
        }
        return ResponseEntity.ok(profiles.view(saved));
    }

    // ── POST /accounts/{id}/credentials ───────────────────────────────────────
    //
    // Sets a password (and optional PIN) for the first time.
    // Intended for OAuth2 users who registered via Google / GitHub / Facebook
    // and now want to also be able to log in with email + password.
    //
    // Rules:
    //   • No currentPassword required — this is a first-time setup, not a change.
    //   • Returns 409 if the user already has a password (use PUT /accounts/{id}/password).
    //   • PIN is optional; minimum 4 digits if provided.

    @Override
    public ResponseEntity<?> setUpCredentials(String id, SetupCredentialRequest req, Principal principal,
                                              HttpServletRequest request) {
        ResponseEntity<?> denied = AccountOwnership.deny(id, principal);
        if (denied != null) return denied;

        UserCredential cred = credentialStore.findByUserId(id).orElseGet(() -> new UserCredential(id));

        if (cred.hasPassword()) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(AccountResponses.errorBody("Password already set — use PUT /accounts/{id}/password to change it"));
        }
        // A first password turns a session into a standing way in (sign-in with email and password), so a session alone
        // must not be enough: it needs a current second-factor code, or a password set through recovery instead.
        ResponseEntity<?> confirmed = stepUp.confirm(id, null, request);
        if (confirmed != null) return confirmed;

        cred.setPasswordHash(encoder.encode(req.getPassword()));
        if (req.getPin() != null && !req.getPin().isBlank()) {
            cred.setPinHash(encoder.encode(req.getPin()));
        }
        cred.setUpdatedAt(Instant.now());
        credentialStore.save(cred);

        emit(request, EventType.PASSWORD_SET, id, Map.of());
        if (req.getPin() != null && !req.getPin().isBlank()) {
            emit(request, EventType.PIN_SET, id, Map.of());
        }

        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
                "message",      "Credentials set — you can now log in with email + password",
                "hasPassword",  true,
                "hasPin",       cred.hasPin()
        ));
    }

    // ── PUT /accounts/{id}/password ───────────────────────────────────────────

    @Override
    public ResponseEntity<?> changePassword(String id, ChangePasswordRequest req, Principal principal,
                                            HttpServletRequest request) {
        ResponseEntity<?> denied = AccountOwnership.deny(id, principal);
        if (denied != null) return denied;

        UserCredential cred = credentialStore.findByUserId(id).orElse(null);
        if (cred == null || !cred.hasPassword())
            return ResponseEntity.badRequest()
                    .body(AccountResponses.errorBody("No password set — use POST /accounts/{id}/credentials first"));

        if (!encoder.matches(req.getCurrentPassword(), cred.getPasswordHash()))
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(AccountResponses.errorBody("Current password is incorrect"));

        cred.setPasswordHash(encoder.encode(req.getNewPassword()));
        cred.setUpdatedAt(Instant.now());
        credentialStore.save(cred);

        // Whoever holds another session (a stolen one included) loses it; the device that made the change keeps its own.
        if (sessionStore != null) {
            String current = dev.tsk.auth.autoconfigure.security.TskAuthDetails.sessionIdOf(principal);
            if (current != null) sessionStore.revokeAllByUserIdExcept(id, current);
            else sessionStore.revokeAllByUserId(id);
        }
        emit(request, EventType.PASSWORD_CHANGED, id, Map.of());
        return ResponseEntity.ok(Map.of("message", "Password changed successfully"));
    }

    // ── PUT /accounts/{id}/pin ────────────────────────────────────────────────
    //
    // Set or change the PIN. PIN is optional and can be used as a lightweight
    // second factor or as the primary credential for PIN-based login.
    // Requires the current PIN if one is already set.

    @Override
    public ResponseEntity<?> changePin(String id, ChangePinRequest req, Principal principal, HttpServletRequest request) {
        ResponseEntity<?> denied = AccountOwnership.deny(id, principal);
        if (denied != null) return denied;

        UserCredential cred = credentialStore.findByUserId(id).orElseGet(() -> new UserCredential(id));

        boolean hadPin = cred.hasPin();
        if (hadPin) {
            if (req.getCurrentPin() == null || req.getCurrentPin().isBlank())
                return ResponseEntity.badRequest()
                        .body(AccountResponses.errorBody("currentPin is required to change an existing PIN"));
            if (!encoder.matches(req.getCurrentPin(), cred.getPinHash()))
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(AccountResponses.errorBody("Current PIN is incorrect"));
        }

        cred.setPinHash(encoder.encode(req.getNewPin()));
        cred.setUpdatedAt(Instant.now());
        credentialStore.save(cred);

        emit(request, hadPin ? EventType.PIN_CHANGED : EventType.PIN_SET, id, Map.of());
        return ResponseEntity.ok(Map.of("message", "PIN set successfully"));
    }

    // ── GET /accounts/{id}/credentials ────────────────────────────────────────
    //
    // Tells the frontend which login methods are available for this account.
    // Used to decide whether to show "Set Password" modal after OAuth2 login.

    @Override
    public ResponseEntity<?> credentials(String id, Principal principal) {
        ResponseEntity<?> denied = AccountOwnership.deny(id, principal);
        if (denied != null) return denied;

        BaseUser user = userStore.findById(id).orElse(null);
        if (user == null) return notFound();

        UserCredential cred = credentialStore.findByUserId(id).orElse(null);
        return ResponseEntity.ok(Map.of(
                "providers",   signInMethods.of(id),
                "hasPassword", cred != null && cred.hasPassword(),
                "hasPin",      cred != null && cred.hasPin(),
                "hasMfa",      user.isMfaEnabled()
        ));
    }

    // ── DELETE /accounts/{id} ─────────────────────────────────────────────────

    @Override
    public ResponseEntity<?> delete(String id, DeleteAccountRequest body, Principal principal,
                                    HttpServletResponse response, HttpServletRequest request) {
        ResponseEntity<?> denied = AccountOwnership.deny(id, principal);
        if (denied != null) return denied;
        ResponseEntity<?> confirmed = stepUp.confirm(id, body == null ? null : body.getPassword(), request);
        if (confirmed != null) return confirmed;

        boolean[] deleted = {false};
        userStore.findById(id).ifPresent(user -> {
            user.setDeleted(true);
            user.setStatus("INACTIVE");
            user.setUpdatedAt(Instant.now());
            userStore.save(user);
            deleted[0] = true;
        });
        if (deleted[0]) {
            // The account is gone: its sessions and the tokens already issued must stop working with it
            // (an admin delete already did this; a self-delete left them live).
            if (sessionStore != null) sessionStore.revokeAllByUserId(id);
            tokenCutoff.revokeAllTokens(id);
            emit(request, EventType.USER_DELETED, id, Map.of("self", "true"));
        }

        // Clear the refresh cookie and the companion session-id cookie
        response.addHeader("Set-Cookie", cookies.clearRefresh());
        response.addHeader("Set-Cookie", cookies.clearSessionId());
        return ResponseEntity.ok(Map.of("message", "Account deleted successfully"));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static ResponseEntity<?> notFound() {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(AccountResponses.errorBody("User not found"));
    }
}
