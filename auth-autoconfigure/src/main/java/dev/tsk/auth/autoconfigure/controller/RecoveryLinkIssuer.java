package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.lock.AccountLock;
import dev.tsk.auth.autoconfigure.event.EventPublishing;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.util.MaskUtil;
import dev.tsk.auth.core.util.SecureTokens;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;

/**
 * The background half of {@code POST /recoveries}: finds the account, stores a single-use reset token (only its SHA-256
 * at rest) and mails the link. Runs after the caller has had the same answer for a known and an unknown address.
 */
final class RecoveryLinkIssuer {

    private static final Logger log = LoggerFactory.getLogger(TskRecoveriesController.class);

    private final UserStore            userStore;
    private final CredentialStore      credentialStore;
    private final AuthEventPublisher   eventPublisher;
    private final AuthNotificationPort notificationPort;
    private final String               resetUrlBase;
    private final long                 tokenExpiryMinutes;

    RecoveryLinkIssuer(UserStore userStore, CredentialStore credentialStore, AuthEventPublisher eventPublisher,
                       AuthNotificationPort notificationPort, String resetUrlBase, long tokenExpiryMinutes) {
        this.userStore          = userStore;
        this.credentialStore    = credentialStore;
        this.eventPublisher     = eventPublisher;
        this.notificationPort   = notificationPort;
        this.resetUrlBase       = resetUrlBase;
        this.tokenExpiryMinutes = tokenExpiryMinutes;
    }

    /** Looks the account up, stores a single-use reset token and mails the link, if the account exists and is active or locked. */
    void issueFor(String email) {
        try {
            doIssueFor(email);
        } catch (RuntimeException e) {
            log.error("[tsk-auth] Password reset for {} failed: {}", MaskUtil.maskEmail(email), e.toString());
        }
    }

    private void doIssueFor(String email) {
        userStore.findByEmail(email).ifPresent(user -> {
            // A locked account may reset: redeeming the emailed link proves the owner, and the reset unlocks it.
            if (!user.isActive() && !(AccountLock.LOCKED_STATUS.equalsIgnoreCase(user.getStatus()) && !user.isDeleted())) {
                log.info("[tsk-auth] forgot-password skipped: inactive account email={}",
                        MaskUtil.maskEmail(email));
                return; // inactive / deleted accounts — silently skip
            }

            String rawToken  = SecureTokens.newToken();   // 256 random bits
            String tokenHash = sha256Hex(rawToken);
            Instant expiresAt = Instant.now().plusSeconds(tokenExpiryMinutes * 60);

            UserCredential cred = credentialStore.findByUserId(user.getId())
                    .orElseGet(() -> new UserCredential(user.getId()));

            cred.setResetTokenHash(tokenHash);
            cred.setResetTokenExpiresAt(expiresAt);
            cred.setResetTokenUsed(false);
            cred.setUpdatedAt(Instant.now());
            credentialStore.save(cred);

            String resetLink = resetUrlBase.stripTrailing()
                    + "/auth/reset-password?token=" + rawToken;   // a page of the FRONTEND, which POSTs the token to /recoveries/confirmations

            // Only for a real, active account (the response to the caller is identical either way). Its own event:
            // the reset itself is PASSWORD_RESET_COMPLETE; a request alone changes nothing yet.
            EventPublishing.afterCommit(eventPublisher,
                    AuthEvent.of(EventType.PASSWORD_RESET_REQUESTED, user.getId(), "local", null, null, true));

            try {
                notificationPort.sendPasswordResetLink(email, resetLink);
                log.info("[tsk-auth] Password reset link sent to email={}", MaskUtil.maskEmail(email));
            } catch (Exception ex) {
                log.error("[tsk-auth] Failed to send password reset email to {}: {}",
                        MaskUtil.maskEmail(email), ex.getMessage());
                // Don't rethrow — the DB token is stored; user can request again.
                // The caller still receives the generic 200.
            }
        });
    }

    static String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
