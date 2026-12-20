package dev.tsk.auth.adapter.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

/** A user's notification settings (tsk_auth_notification_preference). One row per user who changed the default. */
@Entity
@Table(name = "tsk_auth_notification_preference")
public class JpaNotificationPreference {

    @Id
    @Column(name = "user_id", updatable = false, nullable = false, length = 100)
    private String userId;

    @Column(name = "email_min_severity", nullable = false, length = 10)
    private String emailMinSeverity;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getEmailMinSeverity() { return emailMinSeverity; }
    public void setEmailMinSeverity(String emailMinSeverity) { this.emailMinSeverity = emailMinSeverity; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
