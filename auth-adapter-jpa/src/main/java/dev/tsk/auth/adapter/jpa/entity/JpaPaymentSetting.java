package dev.tsk.auth.adapter.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

/** A runtime setting of tsk-payments, such as the on/off switch ({@code tsk_payment_setting}, V23). */
@Entity
@Table(name = "tsk_payment_setting")
public class JpaPaymentSetting {

    @Id
    @Column(name = "setting_key", updatable = false, nullable = false, length = 120)
    private String key;
    @Column(name = "setting_value", length = 500)
    private String value;
    @Column(name = "updated_by", length = 200)
    private String updatedBy;
    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    public String getKey()                   { return key; }
    public void setKey(String v)             { this.key = v; }
    public String getValue()                 { return value; }
    public void setValue(String v)           { this.value = v; }
    public String getUpdatedBy()             { return updatedBy; }
    public void setUpdatedBy(String v)       { this.updatedBy = v; }
    public Instant getUpdatedAt()            { return updatedAt; }
    public void setUpdatedAt(Instant v)      { this.updatedAt = v; }
}
