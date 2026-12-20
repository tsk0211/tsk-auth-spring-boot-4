package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.event.EventPublishing;
import dev.tsk.auth.autoconfigure.registration.EmailDomainPolicy;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEmailNotificationPort;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.EmailVerificationPort;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.UserStore;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.security.Principal;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;

/**
 * {@code PUT /accounts/{id}/email}: change the email address of the signed-in account, in two steps.
 *
 * <ol>
 *   <li><b>Warning.</b> Without {@code "confirm": true} nothing changes: the response is the warning, naming what
 *       will happen (the address becomes unverified, every device is signed out, the old address is told).</li>
 *   <li><b>Change.</b> With {@code "confirm": true} and the current {@code password}, the email changes immediately;
 *       it is unverified until the new address is verified; all sessions and live access tokens end, so the user
 *       signs in again; the old address gets a notice; a verification email goes to the new address.</li>
 * </ol>
 *
 * Only accounts that sign in with their own credentials ({@code provider = local}) may do this. For an account from a
 * social or OIDC provider the email belongs to that provider and the answer is 403.
 */
@RestController
public class TskAccountEmailController implements AccountEmailApi {

    private static final Logger log = LoggerFactory.getLogger(TskAccountEmailController.class);
    static final String WARNING = "Changing your email signs you out of every device and makes the new address unverified "
            + "until you confirm it from the message we send there. Your old address will be told about the change. "
            + "Send the request again with \"confirm\": true and your current password to go ahead.";

    private final UserStore userStore;
    private final CredentialStore credentialStore;
    private final SessionStore sessionStore;
    private final TokenCutoffPolicy tokenCutoff;
    private final AttemptTracker attemptTracker;
    private final AuthEventPublisher events;
    private final ClientIpExtractor ipExtractor;
    private final EmailDomainPolicy domainPolicy;
    private final ObjectProvider<EmailVerificationPort> verification;
    private final ObjectProvider<AuthEmailNotificationPort> notifier;
    private final PasswordEncoder encoder;

    public TskAccountEmailController(UserStore userStore, CredentialStore credentialStore, SessionStore sessionStore,
                                  TokenCutoffPolicy tokenCutoff, AttemptTracker attemptTracker, AuthEventPublisher events,
                                  ClientIpExtractor ipExtractor, EmailDomainPolicy domainPolicy,
                                  ObjectProvider<EmailVerificationPort> verification,
                                  ObjectProvider<AuthEmailNotificationPort> notifier) {
        this(userStore, credentialStore, sessionStore, tokenCutoff, attemptTracker, events, ipExtractor, domainPolicy,
                verification, notifier, new BCryptPasswordEncoder(12));
    }

    public TskAccountEmailController(UserStore userStore, CredentialStore credentialStore, SessionStore sessionStore,
                                  TokenCutoffPolicy tokenCutoff, AttemptTracker attemptTracker, AuthEventPublisher events,
                                  ClientIpExtractor ipExtractor, EmailDomainPolicy domainPolicy,
                                  ObjectProvider<EmailVerificationPort> verification,
                                  ObjectProvider<AuthEmailNotificationPort> notifier,
                                  PasswordEncoder encoder) {
        this.encoder = java.util.Objects.requireNonNull(encoder, "encoder");
        this.userStore = userStore;
        this.credentialStore = credentialStore;
        this.sessionStore = sessionStore;
        this.tokenCutoff = tokenCutoff;
        this.attemptTracker = attemptTracker;
        this.events = events;
        this.ipExtractor = ipExtractor;
        this.domainPolicy = domainPolicy;
        this.verification = verification;
        this.notifier = notifier;
    }

    @Override
    public ResponseEntity<?> changeEmail(String id, ChangeEmailRequest req, Principal principal,
                                         HttpServletRequest request) {
        ResponseEntity<?> denied = AccountOwnership.deny(id, principal);
        if (denied != null) return denied;
        BaseUser user = userStore.findById(id).orElse(null);
        if (user == null) return error(HttpStatus.NOT_FOUND, "not_found", "Account not found");

        if (req == null || req.newEmail() == null) return error(HttpStatus.BAD_REQUEST, "invalid_request", "newEmail is required");

        String newEmail = normalize(req.newEmail());
        if (!validShape(newEmail) || !domainPolicy.permits(newEmail)) {
            return error(HttpStatus.BAD_REQUEST, "invalid_email", "That is not a usable email address");
        }
        String oldEmail = user.getEmail();
        if (oldEmail != null && oldEmail.equalsIgnoreCase(newEmail)) {
            return error(HttpStatus.BAD_REQUEST, "same_email", "That is already the email on this account");
        }
        BaseUser holder = userStore.findByEmail(newEmail).orElse(null);
        if (holder != null && !holder.getId().equals(user.getId())) {
            return error(HttpStatus.CONFLICT, "email_unavailable", "That email address cannot be used");
        }

        if (!Boolean.TRUE.equals(req.confirm())) {
            return ResponseEntity.ok(Map.of(
                    "confirmationRequired", true,
                    "newEmail", mask(newEmail),
                    "willSignOut", true,
                    "verificationRequired", true,
                    "warning", WARNING));
        }

        String lockKey = "email-change:" + user.getId();
        if (attemptTracker.isLocked(lockKey)) return error(HttpStatus.TOO_MANY_REQUESTS, "too_many_attempts", "Try again later");
        UserCredential cred = credentialStore.findByUserId(user.getId()).orElse(null);
        if (cred == null || !cred.hasPassword()) {
            return error(HttpStatus.BAD_REQUEST, "password_required", "Set a password on this account before changing its email");
        }
        if (req.password() == null || !encoder.matches(req.password(), cred.getPasswordHash())) {
            attemptTracker.recordFailure(lockKey);
            return error(HttpStatus.UNAUTHORIZED, "password_incorrect", "Current password is incorrect");
        }
        attemptTracker.recordSuccess(lockKey);

        user.setEmail(newEmail);
        user.setEmailVerified(false);
        user.setUpdatedAt(Instant.now());
        try {
            userStore.save(user);
        } catch (RuntimeException e) {
            // Most likely a uniqueness race on the address; never reveal which.
            log.warn("[tsk-auth] Email change could not be saved: {}", e.getClass().getSimpleName());
            return error(HttpStatus.CONFLICT, "email_unavailable", "That email address cannot be used");
        }

        // The address is changed. From here nothing may fail the request: the user must be signed out.
        sessionStore.revokeAllByUserId(user.getId());
        tokenCutoff.revokeAllTokens(user.getId());

        String masked = mask(newEmail);
        String ip = ipExtractor != null ? ipExtractor.extract(request) : request.getRemoteAddr();
        EventPublishing.publish(events, ipExtractor, request, EventType.EMAIL_CHANGED, user.getId(), Map.of("detail", masked));
        tell(oldEmail, masked, ip);
        EmailVerificationPort port = verification.getIfAvailable();
        if (port != null) {
            try {
                port.startEmailChangeVerification(user.getId());
            } catch (RuntimeException e) {
                log.warn("[tsk-auth] Could not start verification of the new address: {}", e.getClass().getSimpleName());
            }
        }

        return ResponseEntity.ok(Map.of(
                "emailChanged", true,
                "newEmail", masked,
                "verificationRequired", port != null,
                "signedOut", true,
                "message", "Email changed. You have been signed out; sign in again" + (port != null ? " and verify your new address." : ".")));
    }

    private void tell(String oldEmail, String maskedNew, String ip) {
        if (oldEmail == null || oldEmail.isBlank()) return;
        try {
            AuthEmailNotificationPort port = notifier.getIfAvailable();
            if (port != null) port.sendEmailChangedNotice(oldEmail, maskedNew, Instant.now(), ip);
        } catch (RuntimeException e) {
            log.warn("[tsk-auth] Could not notify the old email address: {}", e.getClass().getSimpleName());
        }
    }

    private static String normalize(String raw) {
        String s = raw.trim();
        int at = s.lastIndexOf('@');
        return at < 0 ? s : s.substring(0, at + 1) + s.substring(at + 1).toLowerCase(Locale.ROOT);
    }

    private static boolean validShape(String email) {
        return dev.tsk.auth.core.util.EmailShape.isSimple(email);
    }

    static String mask(String email) {
        int at = email.lastIndexOf('@');
        return at < 1 ? "***" : email.charAt(0) + "***" + email.substring(at);
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status, String code, String message) {
        return ResponseEntity.status(status).body(Map.of("error", code, "message", message));
    }
}
