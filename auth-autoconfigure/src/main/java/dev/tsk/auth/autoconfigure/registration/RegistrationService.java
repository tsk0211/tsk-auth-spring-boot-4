package dev.tsk.auth.autoconfigure.registration;

import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.autoconfigure.event.EventPublishing;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.PostRegistrationHook;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.autoconfigure.user.UserFieldBinder;
import dev.tsk.auth.autoconfigure.user.UserFieldException;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.util.UsernamePolicy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Instant;

/**
 * Handles new user registration.
 *
 * Responsibilities:
 *   1. Validates email format + password strength + username format (if provided)
 *   2. Checks email + username uniqueness
 *   3. Creates the user as the application's own user class (see UserType)
 *   4. Hashes the password with the shared encoder and persists to UserCredential
 *
 * Consuming apps that need extra fields on registration (plan, tenant, etc.)
 * should extend the adapter's base user class with their own fields, then post-process the
 * returned BaseUser by casting it to their type and adding domain fields.
 * name/avatar are already on BaseUser — set them directly on the returned user if needed.
 */
public class RegistrationService {

    private static final Logger log = LoggerFactory.getLogger(RegistrationService.class);

    private final AuthEventPublisher eventPublisher;
    private final UserStore            userStore;
    private final CredentialStore      credentialStore;
    private final IdAssigner ids;
    private final UserType             userType;
    /** Optional: the application's own user fields. Null means only the base fields. */
    private UserFieldBinder            fieldBinder;
    private final PostRegistrationHook postRegistrationHook;

    private final EmailDomainPolicy emailDomainPolicy;
    private final PasswordEncoder encoder;
    private dev.tsk.auth.core.password.PasswordPolicy passwordPolicy =
            dev.tsk.auth.autoconfigure.crypto.password.TskPasswordPolicy.defaults();

    public RegistrationService(UserStore userStore,
                               CredentialStore credentialStore,
                               IdAssigner ids,
                               UserType userType,
                               PostRegistrationHook postRegistrationHook) {
        this(userStore, credentialStore, ids, userType, postRegistrationHook, null);
    }

    /** @param eventPublisher receives USER_CREATED after a successful registration; may be null (no events) */
    public RegistrationService(UserStore userStore,
                               CredentialStore credentialStore,
                               IdAssigner ids,
                               UserType userType,
                               PostRegistrationHook postRegistrationHook,
                               AuthEventPublisher eventPublisher) {
        this(userStore, credentialStore, ids, userType, postRegistrationHook, eventPublisher,
                EmailDomainPolicy.allowAll());
    }

    /** @param emailDomainPolicy rejects placeholder domains (example.com ...) at sign-up; see {@link EmailDomainPolicy} */
    public RegistrationService(UserStore userStore,
                               CredentialStore credentialStore,
                               IdAssigner ids,
                               UserType userType,
                               PostRegistrationHook postRegistrationHook,
                               AuthEventPublisher eventPublisher,
                               EmailDomainPolicy emailDomainPolicy) {
        this(userStore, credentialStore, ids, userType, postRegistrationHook, eventPublisher, emailDomainPolicy,
                new BCryptPasswordEncoder(12));
    }

    /** @param encoder the shared password encoder that hashes the new password */
    public RegistrationService(UserStore userStore,
                               CredentialStore credentialStore,
                               IdAssigner ids,
                               UserType userType,
                               PostRegistrationHook postRegistrationHook,
                               AuthEventPublisher eventPublisher,
                               EmailDomainPolicy emailDomainPolicy,
                               PasswordEncoder encoder) {
        this.encoder = java.util.Objects.requireNonNull(encoder, "encoder");
        this.emailDomainPolicy = emailDomainPolicy != null ? emailDomainPolicy : EmailDomainPolicy.allowAll();
        this.userStore            = userStore;
        this.credentialStore      = credentialStore;
        this.ids                  = ids;
        this.userType          = userType;
        this.postRegistrationHook = postRegistrationHook;
        this.eventPublisher = eventPublisher;
    }

    /**
     * Registers a new local user.
     *
     * @param email     Required. Stored lowercase-trimmed.
     * @param username  Optional. Must match {@link UsernamePolicy} and be unique if provided.
     * @param password  Required. Minimum 8 characters.
     * @param phone     Optional. Stored as-is.
     * @return The saved BaseUser (an instance of the application's own user class).
     * @throws RegistrationException on validation failure or duplicate email/username.
     */
    @org.springframework.transaction.annotation.Transactional
    public BaseUser register(String email, String username, String password, String phone) {
        return register(email, username, password, phone, java.util.Map.of());
    }

    /**
     * As above, with the application's own user fields as sent by the client. They are converted to the types of the
     * matching fields of the application's user class, validated with its Bean Validation annotations, and anything
     * sensitive, read-only or unknown is dropped (see {@link UserFieldBinder}).
     *
     * @throws UserFieldException when a custom field is not acceptable; nothing has been saved
     */
    // One transaction for the user, its credentials and the post-registration hook: without it a failing hook (the default
    // one assigns the USER role) or a failing credentials write left a half-made account behind, with its email taken.
    @org.springframework.transaction.annotation.Transactional
    public BaseUser register(String email, String username, String password, String phone, java.util.Map<String, Object> customFields) {
        validate(email, password);
        passwordPolicy.enforce(password, java.util.Arrays.asList(email, username));

        String normalizedEmail = email.toLowerCase(java.util.Locale.ROOT).trim();

        if (userStore.existsByEmail(normalizedEmail)) {
            throw new RegistrationException("Email is already registered");
        }
        String trimmedUsername = null;
        if (username != null && !username.isBlank()) {
            trimmedUsername = username.trim();
            if (!UsernamePolicy.isValid(trimmedUsername)) {
                throw new RegistrationException(
                        "Username must be 3-30 characters and contain only letters, numbers, underscores, or dots");
            }
            if (userStore.existsByUsername(trimmedUsername)) {
                throw new RegistrationException("Username is already taken");
            }
        }

        // UserType makes the application's own user class (e.g. their JPA User), found by the persistence adapter.
        // This ensures JPA save() works without type mismatch errors.
        BaseUser user = userType.newUser();
        ids.assign(user);
        user.setEmail(normalizedEmail);
        if (trimmedUsername != null) user.setUsername(trimmedUsername);
        if (phone    != null && !phone.isBlank())    user.setPhoneNumber(phone.trim());
        user.setStatus("ACTIVE");
        user.setEmailVerified(false);
        user.setPhoneVerified(false);
        user.setMfaEnabled(false);
        user.setCreatedAt(Instant.now());
        user.setUpdatedAt(Instant.now());
        if (fieldBinder != null) fieldBinder.onRegister(user, customFields);

        BaseUser saved = userStore.create(user);
        log.info("[tsk-auth] Registered new user id={} email={}", saved.getId(), normalizedEmail);

        // Persist password hash in the separate credentials table
        UserCredential cred = new UserCredential(saved.getId());
        cred.setPasswordHash(encoder.encode(password));
        cred.setUpdatedAt(Instant.now());
        credentialStore.save(cred);

        // Allow the consuming app to run post-registration logic (e.g. assign default role).
        // Runs in the same transaction — any exception rolls back the entire registration.
        postRegistrationHook.onRegistered(saved);

        // Sign-up is not a separate event: a new account is USER_CREATED. After commit, so a rolled-back
        // registration (the app may wrap register() in @Transactional) never announces a user that doesn't exist.
        EventPublishing.afterCommit(eventPublisher,
                AuthEvent.of(EventType.USER_CREATED, saved.getId(), "local", null, null, true));

        return saved;
    }

    /** The rules a new password must meet; the built-in defaults until set. */
    public void setPasswordPolicy(dev.tsk.auth.core.password.PasswordPolicy policy) {
        this.passwordPolicy = java.util.Objects.requireNonNull(policy, "policy");
    }

    public void setUserFieldBinder(UserFieldBinder fieldBinder) {
        this.fieldBinder = fieldBinder;
    }

    // ── Private ──────────────────────────────────────────────────────────────

    private void validate(String email, String password) {
        if (email == null || email.isBlank())
            throw new InvalidRegistrationException("Email is required");
        // One @, no whitespace, and a dotted domain with no empty label (so no "a@@b.c", "a@b..c", "a@.b").
        if (!dev.tsk.auth.core.util.EmailShape.hasDottedDomain(email.trim()))
            throw new InvalidRegistrationException("Invalid email address");
        if (!emailDomainPolicy.permits(email))
            throw new InvalidRegistrationException("Please use a real email address (placeholder domains such as example.com are not accepted)");
        if (password == null || password.length() < 8)
            throw new InvalidRegistrationException("Password must be at least 8 characters");
    }

    // ── Exception ─────────────────────────────────────────────────────────────

    /**
     * Thrown when registration fails due to validation or uniqueness constraints.
     * Mapped to HTTP 409 Conflict by AuthRegistrationController.
     */
    public static class RegistrationException extends RuntimeException {
        public RegistrationException(String message) { super(message); }
    }

    /**
     * The submitted values are not acceptable (malformed or placeholder email, short password). A bad request
     * (400), unlike its parent which signals a conflict with an existing account (409).
     */
    public static class InvalidRegistrationException extends RegistrationException {
        public InvalidRegistrationException(String message) { super(message); }
    }
}
