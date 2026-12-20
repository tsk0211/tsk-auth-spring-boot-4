package dev.tsk.auth.autoconfigure.bootstrap;

import dev.tsk.auth.autoconfigure.AuthProperties;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.port.UserStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Enforces the single-owner invariant on every startup:
 *
 *  1. email + password MUST be configured — startup fails otherwise.
 *  2. If an OWNER already exists (an ACTIVE, ALLOW-effect GLOBAL-scope relationship with role
 *     "OWNER" — REVOKED and DENY rows do not count as an owner):
 *       - same email as the property → nothing to do (idempotent restart)
 *       - different email → startup FAILS (owner identity mismatch)
 *         Fix: revoke the offending relationship, update the property, restart.
 *       - relationship points at a user id that no longer exists → startup FAILS as an orphaned
 *         assignment, naming the relationship id to revoke.
 *  3. If no OWNER exists → create one from the configured email + password.
 *
 * The OWNER role is always "OWNER" — it cannot be overridden via config. Ownership is expressed as
 * a single {@code Relationship(subject=user, resource=GLOBAL, role=OWNER)} row rather than a rank
 * field — there is no rank concept left in this model, "OWNER" is just the name of the role every
 * built-in permission is seeded onto (see the V1 baseline migration).
 */
public class OwnerBootstrap implements ApplicationRunner {

    static final String OWNER_ROLE = "OWNER";

    private static final Logger log = LoggerFactory.getLogger(OwnerBootstrap.class);

    private final UserStore userStore;
    private final CredentialStore credentialStore;
    private final RelationshipPort relationshipPort;
    private final IdAssigner ids;
    private final UserType userType;
    private final AuthProperties props;
    private final PasswordEncoder encoder;

    public OwnerBootstrap(UserStore userStore,
                          CredentialStore credentialStore,
                          RelationshipPort relationshipPort,
                          IdAssigner ids,
                          UserType userType,
                          AuthProperties props) {
        this(userStore, credentialStore, relationshipPort, ids, userType, props, new BCryptPasswordEncoder(12));
    }

    public OwnerBootstrap(UserStore userStore,
                          CredentialStore credentialStore,
                          RelationshipPort relationshipPort,
                          IdAssigner ids,
                          UserType userType,
                          AuthProperties props,
                          PasswordEncoder encoder) {
        this.encoder = java.util.Objects.requireNonNull(encoder, "encoder");
        this.userStore = userStore;
        this.credentialStore = credentialStore;
        this.relationshipPort = relationshipPort;
        this.ids = ids;
        this.userType = userType;
        this.props = props;
    }

    // One transaction: a failure between creating the user and granting OWNER would otherwise leave an owner-less user
    // whose email blocks the retry on the next start (the unique key), and the application could never start again.
    @Override
    @org.springframework.transaction.annotation.Transactional
    public void run(ApplicationArguments args) {
        AuthProperties.Bootstrap.Owner cfg = props.getBootstrap().getOwner();
        String email    = cfg.getEmail()    == null ? "" : cfg.getEmail().trim().toLowerCase(Locale.ROOT);
        String password = cfg.getPassword() == null ? "" : cfg.getPassword();

        // ── Mandatory config guard ────────────────────────────────────────────────
        if (email.isBlank() || password.isBlank()) {
            throw new IllegalStateException(
                "[tsk-auth] OwnerBootstrap: tsk.auth.bootstrap.owner.email and " +
                "tsk.auth.bootstrap.owner.password are required when security is enabled. " +
                "Set them in your application properties or via environment variables " +
                "TSK_AUTH_BOOTSTRAP_OWNER_EMAIL / TSK_AUTH_BOOTSTRAP_OWNER_PASSWORD.");
        }

        // ── Check who currently holds a GLOBAL-scope OWNER relationship ───────────
        // Only an ACTIVE, ALLOW-effect assignment counts as "someone is the owner". A REVOKED row
        // is history and a DENY row is the opposite of a grant — treating either as an existing
        // owner would wedge startup forever with no owner able to be created.
        List<Relationship> ownerRelationships = relationshipPort
                .findByResourceAndRole(ResourceRef.global(), OWNER_ROLE)
                .stream()
                .filter(r -> r.isActive() && !r.isDeny())
                .toList();

        if (!ownerRelationships.isEmpty()) {
            Relationship existing = ownerRelationships.get(0);
            String existingOwnerId = existing.subject().principalId();
            Optional<BaseUser> existingOwner = userStore.findById(existingOwnerId);

            if (existingOwner.isEmpty()) {
                // Orphaned assignment: the relationship survived but the user row didn't. Silently
                // creating a second OWNER would break the single-owner invariant, so fail — but say
                // what actually happened instead of reporting a bogus '<unknown>' email mismatch,
                // which sent operators looking for an owner account that no longer exists.
                throw new IllegalStateException(
                    "[tsk-auth] OwnerBootstrap: orphaned OWNER assignment. Relationship '" + existing.id() +
                    "' grants GLOBAL/OWNER to user id '" + existingOwnerId + "', but no such user exists. " +
                    "Revoke that relationship (UPDATE tsk_auth_relationship SET status='REVOKED' WHERE id='" +
                    existing.id() + "') and restart to have the configured owner recreated.");
            }

            String existingEmail = existingOwner.get().getEmail();

            if (!email.equals(existingEmail)) {
                throw new IllegalStateException(
                    "[tsk-auth] OwnerBootstrap: owner identity mismatch. " +
                    "The DB has OWNER '" + existingEmail + "' but the property says '" + email + "'. " +
                    "To transfer ownership: revoke that user's GLOBAL/OWNER relationship, update " +
                    "tsk.auth.bootstrap.owner.email, and restart.");
            }

            log.info("[tsk-auth] OwnerBootstrap: OWNER '{}' already exists — nothing to do", email);
            return;
        }

        // ── No OWNER — create one ──────────────────────────────────────────────────
        BaseUser user = userType.newUser();
        ids.assign(user);
        String id = user.getId();
        user.setEmail(email);
        user.setStatus("ACTIVE");
        user.setEmailVerified(true);
        user.setCreatedAt(Instant.now());
        user.setUpdatedAt(Instant.now());
        userStore.create(user);

        UserCredential cred = new UserCredential(id);
        cred.setPasswordHash(encoder.encode(password));
        cred.setUpdatedAt(Instant.now());
        credentialStore.save(cred);

        relationshipPort.grant(PrincipalRef.user(id), ResourceRef.global(), OWNER_ROLE, "owner-bootstrap");

        log.info("[tsk-auth] OwnerBootstrap: created OWNER '{}'", email);
    }

}
