package dev.tsk.auth.core.model;

import java.time.Instant;
import java.util.List;

/**
 * Minimal user identity. Extend this in your application to add domain fields.
 *
 * JPA app:    @Entity @Table(name="users") public class User extends BaseUser { ... }
 * Mongo app:  @Document(collection="users") public class User extends BaseUser { ... }
 *
 * The auth module only ever reads/writes fields defined here.
 * Your domain fields (plan, tenant, preferences, etc.) live in the subclass.
 * name/avatar are included here (not left to the subclass) because the OAuth2/OIDC
 * providers already hand them to us on every login — the module fills them in itself.
 */
public class BaseUser {

    @dev.tsk.auth.core.id.GeneratedId(prefix = "US", letters = dev.tsk.auth.core.id.IdCase.UPPER)
    private String id;

    private String email;

    private String username;

    /** Display name. Set by the module on OAuth2/OIDC login from the provider's claims. */
    private String name;

    /** Avatar/profile picture URL. Set by the module on OAuth2/OIDC login from the provider's claims. */
    private String avatar;

    /** Required for SMS OTP availability. Null = SMS OTP not offered to this user. */
    private String phoneNumber;

    /** ACTIVE | SUSPENDED | INACTIVE */
    private String status = "ACTIVE";

    private boolean emailVerified = false;

    private boolean phoneVerified = false;

    /**
     * Whether the user has an ACTIVE second factor. A summary of the user's {@code Factor} records, written
     * only by {@code FactorService}; do not set it yourself.
     */
    private boolean mfaEnabled = false;

    /**
     * The type of the user's default second factor ("TOTP" | "WEBAUTHN" | "EMAIL" | "SMS" | a custom type):
     * the one challenged first at login. Non-null only when mfaEnabled = true. Stored in the DB column
     * mfa_type; like {@link #mfaEnabled} it is derived from the factors.
     */
    private String mfaType;

    /**
     * Soft-delete flag. Defaults to false (not deleted).
     * Consuming apps that want soft-delete support should:
     *   1. Override this getter in their JPA entity with @Column(name="deleted")
     *   2. Add ALTER TABLE users ADD COLUMN deleted BOOLEAN NOT NULL DEFAULT FALSE
     * Auth flows check isActive() which includes this flag, so soft-deleted users cannot log in.
     */
    private boolean deleted = false;

    private Instant lastLoginAt;

    private Instant createdAt;

    private Instant updatedAt;

    public BaseUser() {}

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }

    public String getAvatar() { return avatar; }
    public void setAvatar(String avatar) { this.avatar = avatar; }

    public String getPhoneNumber() { return phoneNumber; }
    public void setPhoneNumber(String phoneNumber) { this.phoneNumber = phoneNumber; }

    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }


    public boolean isEmailVerified() { return emailVerified; }
    public void setEmailVerified(boolean emailVerified) { this.emailVerified = emailVerified; }

    public boolean isPhoneVerified() { return phoneVerified; }
    public void setPhoneVerified(boolean phoneVerified) { this.phoneVerified = phoneVerified; }

    public boolean isMfaEnabled() { return mfaEnabled; }
    public void setMfaEnabled(boolean mfaEnabled) { this.mfaEnabled = mfaEnabled; }

    public String getMfaType() { return mfaType; }
    public void setMfaType(String mfaType) { this.mfaType = mfaType; }

    public boolean isDeleted() { return deleted; }
    public void setDeleted(boolean deleted) { this.deleted = deleted; }

    /**
     * Returns the user's roles for inclusion in the JWT.
     * Override in your entity to return real roles from your domain model.
     * Example: return List.of("ADMIN", "TECHNICIAN");
     */
    public List<String> getRoles() { return List.of(); }

    /**
     * Returns the user's fine-grained permissions for inclusion in the JWT.
     * Override in your entity to return real permissions from your domain model.
     */
    public List<String> getPermissions() { return List.of(); }

    /**
     * Returns the effective permissions to embed in the JWT.
     *
     * Three authorization modes — choose one per application, implemented here:
     *
     * <b>Mode 1 — Role-based (permissions silently handled by role)</b>
     *   Override this method in your User entity to derive permissions from roles
     *   using your app's PermissionMapper. getPermissions() stays empty (no per-user rows).
     *   Example:
     *     {@literal @}Override public List<String> getEffectivePermissions() {
     *         if (!getPermissions().isEmpty()) return getPermissions();
     *         return getRolesAsEnum().stream()
     *             .flatMap(r -> PermissionMapper.defaultPermissionsFor(r).stream())
     *             .map(p -> p.name()).distinct().collect(toList());
     *     }
     *
     * <b>Mode 2 — Role + Permissions</b>
     *   Store both roles and explicit permissions. The override above already handles this:
     *   non-empty permissions take priority; roles are the fallback.
     *
     * <b>Mode 3 — Permissions only</b>
     *   Override getPermissions() to return stored permissions. This method returns them
     *   directly (no role derivation needed).
     *
     * Default: delegates to getPermissions() — no behavioural change for existing apps.
     */
    public List<String> getEffectivePermissions() {
        return getPermissions();
    }

    public Instant getLastLoginAt() { return lastLoginAt; }
    public void setLastLoginAt(Instant lastLoginAt) { this.lastLoginAt = lastLoginAt; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }

    public boolean isActive() {
        return "ACTIVE".equalsIgnoreCase(status) && !deleted;
    }

    public boolean hasPhoneNumber() {
        return phoneNumber != null && !phoneNumber.isBlank();
    }
}
