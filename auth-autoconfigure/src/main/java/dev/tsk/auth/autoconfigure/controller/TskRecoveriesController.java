package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.util.MaskUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Map;

/**
 * Forgot-password flow.
 *
 * <h3>Two-step design:</h3>
 *
 * <b>Step 1 — Request a reset link</b>
 * <pre>
 *   POST /recoveries
 *   Body: { "email": "user@example.com" }
 *   Response: 202 always (email enumeration-safe)
 * </pre>
 *
 * Server generates a secure random token, stores its SHA-256 hash in
 * {@code user_credentials.reset_token_hash} with a 15-minute expiry, then
 * calls {@link AuthNotificationPort#sendPasswordResetLink} to deliver the link.
 *
 * <b>Step 2 — Consume the reset link</b>
 * <pre>
 *   POST /recoveries/validations     (does the link still work? changes nothing)
 *   POST /recoveries/confirmations
 *   Body: { "token": "&lt;raw-token&gt;", "newPassword": "NewPass@123" }
 * </pre>
 *
 * Server hashes the token, looks it up in user_credentials, validates expiry,
 * sets the new password hash, clears the reset token, and revokes all
 * active sessions so the user must re-authenticate on every device.
 *
 * <h3>Security properties:</h3>
 * <ul>
 *   <li>SHA-256 at rest — a DB read cannot replay the token.</li>
 *   <li>Single-use — token cleared the moment it is consumed.</li>
 *   <li>15-minute TTL — short window limits brute-force exposure.</li>
 *   <li>Email enumeration-safe — always returns 200 on step 1.</li>
 *   <li>Rate-limited — 5 requests per 15 minutes per email by default ({@link RecoveryRequestLimit}).</li>
 *   <li>Session revocation — all device sessions invalidated on reset.</li>
 * </ul>
 *
 * <h3>Configuration:</h3>
 * <pre>
 *   tsk.auth.forgot-password.reset-url-base=https://app.example.com
 *   tsk.auth.forgot-password.token-expiry-minutes=15   # optional, default 15
 * </pre>
 *
 * The consuming app must provide a {@link AuthNotificationPort} bean. If none
 * is present, the endpoint returns 503 with a clear error message.
 */
@RestController
public class TskRecoveriesController implements RecoveriesApi {

    /** Voids live access tokens on a password reset. Set by the auto-configuration; inert when nothing is wired. */
    private dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy tokenCutoff =
            dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy.off();

    public void setTokenCutoffPolicy(dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy policy) {
        this.tokenCutoff = policy != null ? policy : dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy.off();
    }


    private static final Logger log = LoggerFactory.getLogger(TskRecoveriesController.class);

    /**
     * Where the lookup, the token and the email run. A real mail send takes a while, so doing it before answering would make
     * a request for an existing account measurably slower than one for an unknown address, however alike the two answers are.
     * The default runs it on the calling thread (what the unit tests want); the auto-configuration gives it a bounded
     * background pool, see {@link #backgroundExecutor()}.
     */
    private java.util.concurrent.Executor executor = Runnable::run;

    /** Replaces the per-address request limit (the configuration sets 5 per 15 minutes). */
    /** A completed reset also unlocks an account that failed sign-ins locked: the emailed link proved the owner. */
    public void setAccountLock(dev.tsk.auth.core.lock.AccountLock lock) {
        this.accountLock = lock;
    }

    public void setRequestLimit(RecoveryRequestLimit limit) {
        this.requestLimit = java.util.Objects.requireNonNull(limit, "limit");
    }

    public void setExecutor(java.util.concurrent.Executor executor) {
        this.executor = executor != null ? executor : Runnable::run;
    }

    /** A small bounded pool for sending reset mails: when it is full a request is dropped (and logged), never blocked. */
    public static java.util.concurrent.ExecutorService backgroundExecutor() {
        java.util.concurrent.ThreadPoolExecutor pool = new java.util.concurrent.ThreadPoolExecutor(
                1, 4, 60, java.util.concurrent.TimeUnit.SECONDS, new java.util.concurrent.ArrayBlockingQueue<>(500),
                runnable -> {
                    Thread t = new Thread(runnable, "tsk-auth-recovery-mail");
                    t.setDaemon(true);
                    return t;
                },
                (runnable, p) -> log.warn("[tsk-auth] Password-reset mail queue is full; a request was dropped. The user can ask again."));
        return pool;
    }

    private final PasswordEncoder encoder;

    private final UserStore            userStore;
    private final CredentialStore      credentialStore;
    private final SessionStore         sessionStore;
    private RecoveryRequestLimit       requestLimit;
    private dev.tsk.auth.core.lock.AccountLock accountLock;   // null = no full account lock
    private final AuthEventPublisher   eventPublisher;
    private final AuthNotificationPort notificationPort;   // null = no implementation provided
    private final RecoveryLinkIssuer   issuer;

    public TskRecoveriesController(
            UserStore userStore,
            CredentialStore credentialStore,
            SessionStore sessionStore,
            AttemptTracker attemptTracker,
            AuthEventPublisher eventPublisher,
            ObjectProvider<AuthNotificationPort> notificationPort,   // may be null
            String resetUrlBase,
            long tokenExpiryMinutes) {
        this(userStore, credentialStore, sessionStore, attemptTracker, eventPublisher, notificationPort,
                resetUrlBase, tokenExpiryMinutes, new BCryptPasswordEncoder(12));
    }

    public TskRecoveriesController(
            UserStore userStore,
            CredentialStore credentialStore,
            SessionStore sessionStore,
            AttemptTracker attemptTracker,
            AuthEventPublisher eventPublisher,
            ObjectProvider<AuthNotificationPort> notificationPort,
            String resetUrlBase,
            long tokenExpiryMinutes,
            PasswordEncoder encoder) {
        this.encoder = java.util.Objects.requireNonNull(encoder, "encoder");
        this.userStore         = userStore;
        this.credentialStore   = credentialStore;
        this.sessionStore      = sessionStore;
        this.requestLimit      = RecoveryRequestLimit.of(attemptTracker);
        this.eventPublisher    = eventPublisher;
        this.notificationPort  = notificationPort.getIfAvailable(() -> null);
        this.issuer            = new RecoveryLinkIssuer(userStore, credentialStore, eventPublisher, this.notificationPort,
                resetUrlBase, tokenExpiryMinutes);
    }

    // ── POST /recoveries ──────────────────────────────────────────────────────

    /**
     * Initiates a password-reset flow for the given email.
     *
     * Always returns HTTP 200 regardless of whether the email is registered.
     * This prevents user enumeration (an attacker cannot tell which emails exist).
     *
     * Rate-limited per email address by {@link RecoveryRequestLimit} (5 requests per 15 minutes by default).
     */
    @Override
    public ResponseEntity<?> start(StartRecoveryRequest req) {
        if (notificationPort == null) {
            log.error("[tsk-auth] POST /recoveries called but no AuthNotificationPort " +
                      "bean is registered. Provide an @Bean AuthNotificationPort implementation.");
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .body(RecoveryResponses.error("Email delivery is not configured on this server."));
        }

        String email = req.email().trim().toLowerCase(java.util.Locale.ROOT);

        // Counted for every address, BEFORE looking up whether it exists: counting only known ones would make the
        // limit a side channel for account enumeration, even though the response is always the same.
        if (!requestLimit.allow(email)) {
            log.warn("[tsk-auth] forgot-password rate-limited for email={}", MaskUtil.maskEmail(email));
            return ResponseEntity.accepted().body(RecoveryResponses.genericResponse());
        }

        // Everything that differs between a known and an unknown address happens after the answer has gone.
        executor.execute(() -> issuer.issueFor(email));

        // Always 200 — never reveal whether the email is registered.
        return ResponseEntity.accepted().body(RecoveryResponses.genericResponse());
    }

    // ── POST /recoveries/validations ──────────────────────────────────────────

    /**
     * Tells a reset page whether its link still works, before the person types a new password. Changes nothing: the
     * token stays usable. Answers 200 for a usable link, 400 for an unknown or used one and 410 for an expired one,
     * the same codes {@link #confirm} uses.
     */
    @Override
    public ResponseEntity<?> validate(ValidateRecoveryRequest req) {
        UserCredential cred = credentialStore.findByResetTokenHash(RecoveryLinkIssuer.sha256Hex(req.token().trim())).orElse(null);
        ResponseEntity<?> unusable = RecoveryResponses.unusableToken(cred);
        if (unusable != null) {
            return unusable;
        }
        return ResponseEntity.ok(Map.of("valid", true, "expiresAt", cred.getResetTokenExpiresAt().toString()));
    }

    // ── POST /recoveries/confirmations ────────────────────────────────────────

    /**
     * Validates the reset token and sets the new password.
     *
     * On success:
     * <ol>
     *   <li>New password is hashed with the shared password encoder and saved.</li>
     *   <li>Reset token is cleared (hash, expiry, used-flag).</li>
     *   <li>An account locked by failed sign-ins is unlocked.</li>
     *   <li>All active sessions for the user are revoked — every device must re-login.</li>
     *   <li>{@link EventType#PASSWORD_RESET_COMPLETE} event is published.</li>
     * </ol>
     */
    @Override
    public ResponseEntity<?> confirm(ConfirmRecoveryRequest req) {
        String tokenHash = RecoveryLinkIssuer.sha256Hex(req.token().trim());

        UserCredential cred = credentialStore.findByResetTokenHash(tokenHash).orElse(null);
        ResponseEntity<?> unusable = RecoveryResponses.unusableToken(cred);
        if (unusable != null) {
            return unusable;
        }

        // Take the token in one atomic step before touching the password. Of two requests carrying the same link at
        // the same moment, only one gets past this line; the other is answered as an invalid link.
        if (!credentialStore.consumeResetToken(tokenHash, Instant.now())) {
            return RecoveryResponses.tokenInvalid();
        }

        cred.setPasswordHash(encoder.encode(req.newPassword()));
        cred.clearResetToken();   // already cleared in the store; keeps this whole-row save from writing it back
        cred.setUpdatedAt(Instant.now());
        credentialStore.save(cred);

        // The reset token was delivered to the account's own mailbox, so redeeming it proves control
        // of the address - record that. This is the recovery path for an account whose email was never
        // verified (e.g. one pre-registered by someone else): it replaces their password, revokes their
        // sessions (below) and lets the real owner link a sign-in provider afterwards.
        try {
            userStore.findById(cred.getUserId()).ifPresent(u -> {
                if (!u.isEmailVerified()) {
                    u.setEmailVerified(true);
                    userStore.save(u);
                }
            });
        } catch (Exception ex) {
            log.warn("[tsk-auth] Could not mark email verified after password reset for userId={}: {}",
                    cred.getUserId(), ex.getMessage());
        }

        if (accountLock != null) accountLock.unlock(cred.getUserId());   // no-op unless it was locked

        // Revoke all sessions — force re-login on every device — and void access tokens already issued, so a stolen
        // token does not outlive the password it was issued under.
        sessionStore.revokeAllByUserId(cred.getUserId());
        tokenCutoff.revokeAllTokens(cred.getUserId());

        // Publish audit event
        try {
            eventPublisher.publish(AuthEvent.of(
                    EventType.PASSWORD_RESET_COMPLETE,
                    cred.getUserId(), "local", null, null, true));
        } catch (Exception ex) {
            log.warn("[tsk-auth] Failed to publish PASSWORD_RESET_COMPLETE event: {}", ex.getMessage());
        }

        log.info("[tsk-auth] Password reset complete for userId={}", cred.getUserId());
        return ResponseEntity.ok(Map.of(
                "success", true,
                "message", "Password reset successfully. You can now log in with your new password."
        ));
    }
}
