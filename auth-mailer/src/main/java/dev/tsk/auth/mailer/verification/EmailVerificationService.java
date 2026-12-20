package dev.tsk.auth.mailer.verification;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.EmailVerificationToken;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEmailNotificationPort;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.EmailVerificationPort;
import dev.tsk.auth.core.port.EmailVerificationStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.mailer.EmailVerificationProperties;
import dev.tsk.auth.mailer.support.Tokens;
import dev.tsk.email.async.EmailAsyncExecutor;
import dev.tsk.email.sender.EmailDeliveryException;
import dev.tsk.email.support.EmailAddresses;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Issues, delivers and checks email-verification tokens.
 *
 * Security properties (each has a test):
 * <ul>
 *   <li>only hashes are stored: SHA-256 of the link token, HMAC of the code (keyed with a key derived from the
 *       master secret, because a 6-digit keyspace is brute-forceable against a bare hash);</li>
 *   <li>single use, enforced by the store's atomic {@code markUsed};</li>
 *   <li>one active token per user: issuing invalidates the previous one;</li>
 *   <li>codes are burned after {@code max-code-attempts} wrong guesses;</li>
 *   <li>a token is bound to the address it was issued for and fails if the user's email changed since;</li>
 *   <li>no method here ever returns or logs a token, link or code.</li>
 * </ul>
 *
 * A token's purpose is EMAIL_VERIFICATION (sign-up) or EMAIL_CHANGE (a new address after a change). The
 * EMAIL_VERIFIED event carries it, so only a sign-up verification leads to the "your account is ready" mail.
 */
public class EmailVerificationService implements EmailVerificationPort {

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }


    private static final Logger log = LoggerFactory.getLogger(EmailVerificationService.class);

    private final EmailVerificationStore store;
    private final UserStore userStore;
    private final AttemptTracker attemptTracker;
    private final AuthEventPublisher eventPublisher;
    private final AuthEmailNotificationPort notificationPort;
    private final EmailVerificationProperties props;
    private final EmailAsyncExecutor executor;
    private final byte[] codeKey;       // null when the mode never uses codes
    private final Clock clock;

    public EmailVerificationService(EmailVerificationStore store, UserStore userStore, AttemptTracker attemptTracker,
                                    AuthEventPublisher eventPublisher, AuthEmailNotificationPort notificationPort,
                                    EmailVerificationProperties props, EmailAsyncExecutor executor, byte[] codeKey, Clock clock) {
        if (props.sendsCode() && (codeKey == null || codeKey.length == 0)) {
            throw new IllegalStateException("[tsk-auth/mailer] email-verification.mode=" + props.getMode()
                    + " needs the master secret (tsk.auth.jwt.master-secret) to key the code hash.");
        }
        this.store = store;
        this.userStore = userStore;
        this.attemptTracker = attemptTracker;
        this.eventPublisher = eventPublisher;
        this.notificationPort = notificationPort;
        this.props = props;
        this.executor = executor;
        this.codeKey = codeKey;
        this.clock = clock;
    }

    // ── Issue ─────────────────────────────────────────────────────────────────

    /** Sign-up verification (purpose EMAIL_VERIFICATION), or the purpose of the user's pending token if they have one. */
    public void issueForUser(String userId) {
        issueForUser(userId, null, "");
    }

    /**
     * A new challenge handle for the browser that is asking for a code, set as an HttpOnly cookie on the current response.
     * Call on the request thread and pass the result to {@link #issueForUser(String, String, String)}; "" when there is none.
     */
    public String newChallengeHandle() {
        return ChallengeHandles.issue(props);
    }

    /**
     * Creates a fresh token for the user and emails it. A no-op for unknown, inactive or already verified users,
     * and while a recent verification email is still within the resend cooldown. Delivery failures are logged and
     * swallowed: the user can request another email.
     *
     * @param purpose null keeps the purpose of the user's pending token, defaulting to a sign-up verification
     */
    public void issueForUser(String userId, String purpose) {
        issueForUser(userId, purpose, "");
    }

    /** @param handle the challenge handle the asking browser received ("" or null: the code is not bound to a browser) */
    public void issueForUser(String userId, String purpose, String handle) {
        if (!props.isActive() || userId == null) return;
        String boundHandle = handle == null ? "" : handle;
        BaseUser user = userStore.findById(userId).orElse(null);
        if (user == null || !user.isActive() || user.isEmailVerified()) return;
        String email = EmailAddresses.normalize(user.getEmail());
        if (!EmailAddresses.isValid(email)) return;

        Instant now = clock.instant().truncatedTo(ChronoUnit.MILLIS);
        Optional<EmailVerificationToken> existing = store.findActiveByUserId(userId);
        // An invitation in progress is the user's verification: do not mail them a second, competing one.
        if (existing.isPresent() && EmailVerificationToken.PURPOSE_INVITATION.equals(existing.get().getPurpose())
                && !isExpired(existing.get().getExpiresAt())) {
            return;
        }
        if (existing.isPresent() && existing.get().getCreatedAt() != null
                && email.equalsIgnoreCase(existing.get().getEmail())
                && existing.get().getCreatedAt().plusSeconds(props.getResendCooldownSeconds()).isAfter(now)) {
            return; // a verification email just went out
        }
        String effectivePurpose = purpose != null ? purpose
                : existing.filter(t -> email.equalsIgnoreCase(t.getEmail())).map(EmailVerificationToken::getPurpose)
                .orElse(EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION);
        store.invalidateForUser(userId);

        String rawToken = props.sendsLink() ? Tokens.newLinkToken() : null;
        String code = props.sendsCode() ? VerificationCodes.generate(props.getCode()) : null;

        EmailVerificationToken token = new EmailVerificationToken();
        ids.assign(token);
        token.setUserId(userId);
        token.setEmail(email);
        token.setPurpose(effectivePurpose);
        token.setCreatedAt(now);
        // Without a link there's no link token to expire; keep expiresAt as the overall deadline.
        token.setExpiresAt(now.plus(props.sendsLink() ? props.getLinkExpiryMinutes() : props.getCodeExpiryMinutes(), ChronoUnit.MINUTES));
        if (rawToken != null) token.setTokenHash(Tokens.sha256Hex(rawToken));
        if (code != null) {
            token.setCodeHash(codeHash(userId, boundHandle, code));
            token.setCodeExpiresAt(now.plus(props.getCodeExpiryMinutes(), ChronoUnit.MINUTES));
        }
        store.create(token);

        String link = rawToken == null ? null
                : dev.tsk.auth.core.util.UrlPaths.stripTrailingSlashes(props.getUrlBase().strip()) + props.getLinkPath() + "?token=" + rawToken;
        String shownCode = code == null ? null : VerificationCodes.display(code,
                VerificationCodes.tag(codeKey, token.getId(), userId, email, code, props.getCode().getCheckTagLength()));
        try {
            notificationPort.sendEmailVerification(email, link, shownCode);
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/mailer] Could not send verification email to {}: {}", EmailAddresses.mask(email),
                    e instanceof EmailDeliveryException ? e.getMessage() : e.getClass().getSimpleName());
        }
    }

    @Override
    public void startEmailChangeVerification(String userId) {
        String handle = newChallengeHandle();   // request thread: the cookie goes on this response
        executor.submit("email-change verification", () -> issueForUser(userId, EmailVerificationToken.PURPOSE_EMAIL_CHANGE, handle));
    }

    // ── Resend (unauthenticated, enumeration-safe) ────────────────────────────

    /** Runs in the background so response time doesn't reveal whether the account exists. */
    @Override
    public void resend(String rawEmail, String ip) {
        // Set for every address alike, so the response is the same whether or not the account exists.
        String handle = newChallengeHandle();
        executor.submit("verification resend", () -> resendNow(rawEmail, ip, handle));
    }

    /**
     * Resends verification mail if, and only if, the account exists, is active and unverified. Rate-limited per
     * email and per IP, and the limits are recorded before the lookup so unknown and known addresses are limited
     * identically.
     */
    public void resendNow(String rawEmail, String ip) {
        resendNow(rawEmail, ip, "");
    }

    public void resendNow(String rawEmail, String ip, String handle) {
        String email = EmailAddresses.normalize(rawEmail);
        if (!EmailAddresses.isValid(email)) return;

        String emailKey = "email-verify-resend:" + email.toLowerCase(java.util.Locale.ROOT);
        String ipKey = "email-verify-resend-ip:" + (ip == null ? "unknown" : ip);
        if (attemptTracker.isLocked(emailKey) || attemptTracker.isLocked(ipKey)) {
            log.warn("[tsk-auth/mailer] verification resend rate-limited for {}", EmailAddresses.mask(email));
            return;
        }
        attemptTracker.recordFailure(emailKey);
        attemptTracker.recordFailure(ipKey);

        userStore.findByEmail(email).ifPresent(user -> issueForUser(user.getId(), null, handle));
    }

    // ── Verify ────────────────────────────────────────────────────────────────

    @Override
    public Outcome verifyToken(String rawToken, String ip) {
        if (rawToken == null || rawToken.isBlank()) return failed(null, ip);
        Optional<EmailVerificationToken> found = store.findByTokenHash(Tokens.sha256Hex(rawToken.trim()));
        if (found.isEmpty()) return failed(null, ip);

        EmailVerificationToken token = found.get();
        if (token.isConsumed()) return failed(token.getUserId(), ip);
        if (isExpired(token.getExpiresAt())) return failedExpired(token.getUserId(), ip);
        return complete(token, ip);
    }

    @Override
    public Outcome verifyCode(String rawEmail, String typedCode, String handle, String ip) {
        String email = EmailAddresses.normalize(rawEmail);
        BaseUser user = EmailAddresses.isValid(email) ? userStore.findByEmail(email).orElse(null) : null;
        String boundHandle = handle == null ? "" : handle;
        VerificationCodes.Parsed typed = VerificationCodes.parse(typedCode);
        if (user == null || codeKey == null) {
            if (codeKey != null) codeHash("-", boundHandle, typed.code()); // similar work on the not-found path
            return failed(null, ip);
        }
        Optional<EmailVerificationToken> active = store.findActiveByUserId(user.getId());
        if (active.isEmpty() || active.get().getCodeHash() == null) return failed(user.getId(), ip);

        EmailVerificationToken token = active.get();
        // Count the attempt first and atomically, so parallel guesses can't each slip under the limit.
        int attempts = store.incrementAttempts(token.getId());
        if (attempts > props.getMaxCodeAttempts()) {
            store.markUsed(token.getId()); // burn it: the user has to request a new email
            return failed(user.getId(), ip);
        }
        // The optional check digits are recomputed from the code, token, user and address; a wrong or missing set is
        // refused before the stored hash is even compared (and it already cost an attempt).
        int tagLength = props.getCode().getCheckTagLength();
        if (tagLength > 0) {
            String expectedTag = VerificationCodes.tag(codeKey, token.getId(), user.getId(), token.getEmail(), typed.code(), tagLength);
            if (!Tokens.constantTimeEquals(expectedTag, typed.tag())) return failed(user.getId(), ip);
        }
        if (isExpired(token.getCodeExpiresAt())) return failedExpired(user.getId(), ip);

        boolean match = !typed.code().isEmpty()
                && Tokens.constantTimeEquals(token.getCodeHash(), codeHash(user.getId(), boundHandle, typed.code()));
        if (!match) return failed(user.getId(), ip);
        return complete(token, ip);
    }

    private Outcome complete(EmailVerificationToken token, String ip) {
        BaseUser user = userStore.findById(token.getUserId()).orElse(null);
        if (user == null || !user.isActive()
                || !EmailAddresses.normalize(user.getEmail() == null ? "" : user.getEmail()).equalsIgnoreCase(token.getEmail())) {
            return failed(token.getUserId(), ip); // user gone, deactivated, or the address changed since issue
        }
        // The atomic single-use gate: only one concurrent request gets to proceed.
        if (!store.markUsed(token.getId())) return failed(token.getUserId(), ip);

        user.setEmailVerified(true);
        user.setUpdatedAt(Instant.now());
        userStore.save(user);

        String purpose = token.getPurpose() == null ? EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION : token.getPurpose();
        eventPublisher.publish(AuthEvent.of(EventType.EMAIL_VERIFIED, user.getId(), "email", ip, null, true, Map.of("purpose", purpose)));
        eventPublisher.publish(AuthEvent.of(EventType.VERIFICATION_SUCCESS, user.getId(), "email", ip, null, true));
        return Outcome.VERIFIED;
    }

    private Outcome failed(String userId, String ip) {
        eventPublisher.publish(AuthEvent.of(EventType.VERIFICATION_FAILED, userId, "email", ip, null, false));
        return Outcome.INVALID;
    }

    private Outcome failedExpired(String userId, String ip) {
        eventPublisher.publish(AuthEvent.of(EventType.VERIFICATION_FAILED, userId, "email", ip, null, false));
        return Outcome.EXPIRED;
    }

    private boolean isExpired(Instant at) {
        return at == null || !clock.instant().isBefore(at);
    }

    /**
     * Keyed hash bound to the user and to the browser's challenge handle: the code alone is not enough, and one user's
     * hash cannot be replayed against another.
     */
    private String codeHash(String userId, String handle, String code) {
        return Tokens.hmacSha256Hex(codeKey, userId + ":" + handle + ":" + code);
    }
}
