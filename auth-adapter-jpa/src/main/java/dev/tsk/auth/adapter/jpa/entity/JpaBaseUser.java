package dev.tsk.auth.adapter.jpa.entity;

import dev.tsk.auth.core.model.BaseUser;
import jakarta.persistence.*;

import java.time.Instant;

/**
 * JPA-annotated base for the user entity. Consuming apps extend this:
 *
 *   @Entity
 *   @Table(name = "users")
 *   public class User extends JpaBaseUser {
 *       // name/avatar are already on JpaBaseUser — add your own domain fields here
 *       private String plan;
 *   }
 *
 * Uses property-access mode (@Id on getter) so annotations are inherited correctly.
 */
@MappedSuperclass
public abstract class JpaBaseUser extends BaseUser {

    @Id
    @Column(name = "id", updatable = false, nullable = false, length = 100)
    @Override
    public String getId() { return super.getId(); }

    @Column(name = "email", nullable = false, unique = true, length = 320)
    @Override
    public String getEmail() { return super.getEmail(); }

    @Column(name = "username", unique = true, length = 100)
    @Override
    public String getUsername() { return super.getUsername(); }

    @Column(name = "name", length = 200)
    @Override
    public String getName() { return super.getName(); }

    @Column(name = "avatar")
    @Override
    public String getAvatar() { return super.getAvatar(); }

    @Column(name = "phone_number", length = 30)
    @Override
    public String getPhoneNumber() { return super.getPhoneNumber(); }

    @Column(name = "status", length = 20, nullable = false)
    @Override
    public String getStatus() { return super.getStatus(); }

    @Column(name = "email_verified", nullable = false)
    @Override
    public boolean isEmailVerified() { return super.isEmailVerified(); }

    @Column(name = "phone_verified", nullable = false)
    @Override
    public boolean isPhoneVerified() { return super.isPhoneVerified(); }

    @Column(name = "mfa_enabled", nullable = false)
    @Override
    public boolean isMfaEnabled() { return super.isMfaEnabled(); }

    @Column(name = "mfa_type", length = 20)
    @Override
    public String getMfaType() { return super.getMfaType(); }

    @Column(name = "last_login_at")
    @Override
    public Instant getLastLoginAt() { return super.getLastLoginAt(); }

    @Column(name = "created_at", nullable = false, updatable = false)
    @Override
    public Instant getCreatedAt() { return super.getCreatedAt(); }

    @Column(name = "updated_at", nullable = false)
    @Override
    public Instant getUpdatedAt() { return super.getUpdatedAt(); }
}
