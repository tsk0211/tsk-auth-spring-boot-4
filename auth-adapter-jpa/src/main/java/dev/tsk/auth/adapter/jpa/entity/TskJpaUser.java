package dev.tsk.auth.adapter.jpa.entity;

import jakarta.persistence.Entity;
import jakarta.persistence.Table;

/**
 * Minimal user entity used when the consuming app has not provided its own.
 * Stored in the "tsk_auth_users" table to avoid conflicts with the app's own users table.
 *
 * For apps that need custom user fields (name, avatar, roles, etc.),
 * extend JpaBaseUser with your own @Entity instead and provide a UserStore @Bean.
 */
@Entity
@Table(name = "tsk_auth_users")
public class TskJpaUser extends JpaBaseUser {
    // No extra fields — use this only for standalone auth-only deployments.
}
