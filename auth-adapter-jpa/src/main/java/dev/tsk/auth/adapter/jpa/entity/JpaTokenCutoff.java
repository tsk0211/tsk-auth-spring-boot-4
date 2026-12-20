package dev.tsk.auth.adapter.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

/** A user's token cutoff (tsk_auth_token_cutoff). One row per user. */
@Entity
@Table(name = "tsk_auth_token_cutoff")
public class JpaTokenCutoff {

    @Id
    @Column(name = "user_id", updatable = false, nullable = false, length = 100)
    private String userId;

    @Column(name = "valid_after", nullable = false)
    private Instant validAfter;

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }
    public Instant getValidAfter() { return validAfter; }
    public void setValidAfter(Instant validAfter) { this.validAfter = validAfter; }
}
