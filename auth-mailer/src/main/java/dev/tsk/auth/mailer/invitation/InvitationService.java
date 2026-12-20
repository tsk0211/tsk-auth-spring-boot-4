package dev.tsk.auth.mailer.invitation;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.EmailVerificationToken;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.EmailVerificationStore;
import dev.tsk.auth.core.port.PostRegistrationHook;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.mailer.AuthMailService;
import dev.tsk.auth.mailer.EmailVerificationProperties;
import dev.tsk.auth.mailer.MailerProperties;
import dev.tsk.auth.mailer.support.Tokens;
import dev.tsk.auth.mailer.verification.VerificationCodes;
import dev.tsk.email.support.EmailAddresses;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Account invitations: the owner creates an account for a person and hands them a link; the person's email gets the code.
 * Accepting needs <b>both</b> plus a password of their own, so a leaked link or a read mailbox alone gets nobody in, and
 * the owner never sees or sets the person's password. Accepting also proves the mailbox, so the address becomes verified.
 *
 * Only hashes are stored (SHA-256 of the link token, keyed HMAC of the code), each invitation works once, the code is
 * burned after the configured number of wrong tries, and the raw link is returned exactly once, to the owner who created it.
 */
public class InvitationService {

    private static final Logger log = LoggerFactory.getLogger(InvitationService.class);
    static final int MIN_PASSWORD = 8;
    /** BCrypt only uses the first 72 bytes, so a longer password is refused instead of being silently cut (same rule as reset). */
    static final int MAX_PASSWORD_BYTES = 72;

    /** Length only, until the application's {@link dev.tsk.auth.core.password.PasswordPolicy} is set. */
    private dev.tsk.auth.core.password.PasswordPolicy passwordPolicy = (password, identity) ->
            password == null || password.length() < MIN_PASSWORD
                    || password.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > MAX_PASSWORD_BYTES
                    ? java.util.List.of(new dev.tsk.auth.core.password.PasswordViolation(
                            dev.tsk.auth.core.password.PasswordViolation.TOO_SHORT, "Password is too short or too long"))
                    : java.util.List.of();

    /** The rules a new member's password must meet; the same policy as sign-up, change and reset. */
    public void setPasswordPolicy(dev.tsk.auth.core.password.PasswordPolicy policy) {
        this.passwordPolicy = java.util.Objects.requireNonNull(policy, "policy");
    }

    public enum InviteProblem { INVALID_EMAIL, EMAIL_TAKEN }

    public static class InviteException extends RuntimeException {
        private final InviteProblem problem;
        InviteException(InviteProblem problem) { super(problem.name()); this.problem = problem; }
        public InviteProblem problem() { return problem; }
    }

    /** What the owner gets back. {@code link} is shown once and is never stored or logged. */
    public record Created(String userId, String email, String link, Instant expiresAt, boolean codeEmailed) {}

    public enum AcceptOutcome { ACCEPTED, INVALID, EXPIRED, WEAK_PASSWORD }

    private final UserStore userStore;
    private final CredentialStore credentialStore;
    private final UserType userType;
    private final IdAssigner ids;
    private final EmailVerificationStore store;
    private final PostRegistrationHook postRegistrationHook;
    private final AuthEventPublisher events;
    private final AuthMailService mail;
    private final EmailVerificationProperties verification;
    private final MailerProperties mailer;
    private final byte[] codeKey;
    private final Clock clock;
    private final PasswordEncoder encoder;

    public InvitationService(UserStore userStore, CredentialStore credentialStore, UserType userType,
                             IdAssigner ids, EmailVerificationStore store, PostRegistrationHook postRegistrationHook,
                             AuthEventPublisher events, AuthMailService mail, EmailVerificationProperties verification,
                             MailerProperties mailer, byte[] codeKey, Clock clock) {
        this(userStore, credentialStore, userType, ids, store, postRegistrationHook, events, mail, verification,
                mailer, codeKey, clock, new BCryptPasswordEncoder(12));
    }

    public InvitationService(UserStore userStore, CredentialStore credentialStore, UserType userType,
                             IdAssigner ids, EmailVerificationStore store, PostRegistrationHook postRegistrationHook,
                             AuthEventPublisher events, AuthMailService mail, EmailVerificationProperties verification,
                             MailerProperties mailer, byte[] codeKey, Clock clock, PasswordEncoder encoder) {
        this.encoder = java.util.Objects.requireNonNull(encoder, "encoder");
        if (codeKey == null || codeKey.length == 0) {
            throw new IllegalStateException("[tsk-auth/mailer] invitations need the master secret (tsk.auth.jwt.master-secret) to key the code hash.");
        }
        this.userStore = userStore;
        this.credentialStore = credentialStore;
        this.userType = userType;
        this.ids = ids;
        this.store = store;
        this.postRegistrationHook = postRegistrationHook;
        this.events = events;
        this.mail = mail;
        this.verification = verification;
        this.mailer = mailer;
        this.codeKey = codeKey;
        this.clock = clock;
    }

    // ── Invite ───────────────────────────────────────────────────────────────

    /** Creates the account (no password, unverified), the invitation, and emails the code. */
    public Created invite(String rawEmail, String name, String invitedBy) {
        // Lower-cased as a whole, exactly like registration, so "Pat@x.com" and "pat@x.com" can never be two accounts.
        String email = rawEmail == null ? null : rawEmail.trim().toLowerCase(java.util.Locale.ROOT);
        if (!EmailAddresses.isValid(email)) throw new InviteException(InviteProblem.INVALID_EMAIL);
        if (userStore.existsByEmail(email)) throw new InviteException(InviteProblem.EMAIL_TAKEN);

        Instant now = clock.instant().truncatedTo(ChronoUnit.MILLIS);
        Instant expires = now.plus(mailer.getInvitation().getExpiryHours(), ChronoUnit.HOURS);

        BaseUser user = userType.newUser();
        ids.assign(user);
        user.setEmail(email);
        if (name != null && !name.isBlank()) user.setName(name.strip());
        user.setStatus("ACTIVE");
        user.setEmailVerified(false);
        user.setPhoneVerified(false);
        user.setMfaEnabled(false);
        user.setCreatedAt(now);
        user.setUpdatedAt(now);
        BaseUser saved = userStore.create(user);

        // The invitation exists BEFORE the post-registration hook runs, so the verification trigger that wraps the hook
        // sees it and sends no competing verification email.
        String rawToken = Tokens.newLinkToken();
        String code = VerificationCodes.generate(verification.getCode());
        EmailVerificationToken token = new EmailVerificationToken();
        ids.assign(token);
        token.setUserId(saved.getId());
        token.setEmail(email);
        token.setPurpose(EmailVerificationToken.PURPOSE_INVITATION);
        token.setTokenHash(Tokens.sha256Hex(rawToken));
        token.setCodeHash(codeHash(saved.getId(), code));
        token.setCreatedAt(now);
        token.setExpiresAt(expires);
        token.setCodeExpiresAt(expires);
        store.create(token);

        postRegistrationHook.onRegistered(saved);   // the app's own setup, such as the default role
        events.publish(AuthEvent.of(EventType.USER_CREATED, saved.getId(), "invitation", null, null, true,
                Map.of("invitedBy", invitedBy == null ? "" : invitedBy)));

        boolean emailed = true;
        try {
            mail.sendInvitation(email, saved.getName(), code, mailer.getInvitation().getExpiryHours());
        } catch (RuntimeException e) {
            emailed = false;
            log.warn("[tsk-auth/mailer] Could not email the invitation code to {}: {}", EmailAddresses.mask(email), e.getClass().getSimpleName());
        }
        String link = dev.tsk.auth.core.util.UrlPaths.stripTrailingSlashes(verification.getUrlBase().strip()) + mailer.getInvitation().getLinkPath() + "?token=" + rawToken;
        return new Created(saved.getId(), email, link, expires, emailed);
    }

    // ── Accept ───────────────────────────────────────────────────────────────

    public AcceptOutcome accept(String rawToken, String typedCode, String password, String ip) {
        if (rawToken == null || rawToken.isBlank()) return failed(null, ip);
        Optional<EmailVerificationToken> found = store.findByTokenHash(Tokens.sha256Hex(rawToken.trim()));
        if (found.isEmpty() || !EmailVerificationToken.PURPOSE_INVITATION.equals(found.get().getPurpose())) return failed(null, ip);
        EmailVerificationToken token = found.get();
        if (token.isConsumed()) return failed(token.getUserId(), ip);
        if (isExpired(token.getExpiresAt())) {
            failed(token.getUserId(), ip);
            return AcceptOutcome.EXPIRED;
        }
        if (!passwordPolicy.check(password, java.util.Arrays.asList(token.getEmail())).isEmpty()) {
            return AcceptOutcome.WEAK_PASSWORD;
        }

        // Count the attempt first and atomically, so parallel guesses cannot each slip under the limit.
        int attempts = store.incrementAttempts(token.getId());
        if (attempts > verification.getMaxCodeAttempts()) {
            store.markUsed(token.getId());   // burned: the owner has to invite again
            return failed(token.getUserId(), ip);
        }
        String code = VerificationCodes.parse(typedCode).code();
        if (code.isEmpty() || !Tokens.constantTimeEquals(token.getCodeHash(), codeHash(token.getUserId(), code))) {
            return failed(token.getUserId(), ip);
        }

        BaseUser user = userStore.findById(token.getUserId()).orElse(null);
        if (user == null || !user.isActive() || user.getEmail() == null
                || !EmailAddresses.normalize(user.getEmail()).equalsIgnoreCase(token.getEmail())) {
            return failed(token.getUserId(), ip);
        }
        if (!store.markUsed(token.getId())) return failed(token.getUserId(), ip);   // the single-use gate

        UserCredential cred = credentialStore.findByUserId(user.getId()).orElseGet(() -> new UserCredential(user.getId()));
        cred.setPasswordHash(encoder.encode(password));
        cred.setUpdatedAt(clock.instant());
        credentialStore.save(cred);
        user.setEmailVerified(true);
        user.setUpdatedAt(clock.instant());
        userStore.save(user);

        events.publish(AuthEvent.of(EventType.EMAIL_VERIFIED, user.getId(), "email", ip, null, true,
                Map.of("purpose", EmailVerificationToken.PURPOSE_INVITATION)));
        events.publish(AuthEvent.of(EventType.VERIFICATION_SUCCESS, user.getId(), "email", ip, null, true));
        return AcceptOutcome.ACCEPTED;
    }

    private AcceptOutcome failed(String userId, String ip) {
        events.publish(AuthEvent.of(EventType.VERIFICATION_FAILED, userId, "email", ip, null, false));
        return AcceptOutcome.INVALID;
    }

    private boolean isExpired(Instant at) {
        return at == null || !clock.instant().isBefore(at);
    }

    private String codeHash(String userId, String code) {
        return Tokens.hmacSha256Hex(codeKey, userId + "::" + code);
    }
}
