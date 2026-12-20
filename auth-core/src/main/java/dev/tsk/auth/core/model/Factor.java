package dev.tsk.auth.core.model;

import dev.tsk.auth.core.id.GeneratedId;
import dev.tsk.auth.core.id.IdCase;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * One enrolled second factor of a user (an authenticator app, an email address, a security key, a phone).
 * A user can have several. Backup codes are not a factor: they are one set per account.
 *
 * <p>{@code type} is the provider's {@code MfaProvider#mfaType()} (TOTP, EMAIL, WEBAUTHN, SMS, or a custom
 * one). Everything type specific lives in {@link #getData() data} as strings; a provider must encrypt
 * anything secret itself before putting it there. Plain POJO: no Spring or JPA types.
 */
public class Factor {

    @GeneratedId(prefix = "FA", letters = IdCase.UPPER)
    private String id;
    private String userId;
    private String type;
    private FactorStatus status = FactorStatus.PENDING;
    /** Name the user gave it ("Work phone"); optional. */
    private String label;
    /** Provider data: TOTP {@code secret}; EMAIL {@code address}; WEBAUTHN {@code credentialId}, {@code publicKey}, {@code transports}; SMS {@code phone}. */
    private Map<String, String> data = new HashMap<>();
    /**
     * Monotonic replay guard: the last accepted TOTP step, or the WebAuthn signature counter.
     * Null until first used. Only ever raised, through {@code FactorStore#advanceCounter}.
     */
    private Long counter;
    private Instant createdAt;
    private Instant lastUsedAt;

    public Factor() {}

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getType() { return type; }
    public void setType(String type) { this.type = type; }

    public FactorStatus getStatus() { return status; }
    public void setStatus(FactorStatus status) { this.status = status; }

    public String getLabel() { return label; }
    public void setLabel(String label) { this.label = label; }

    public Map<String, String> getData() { return data; }
    public void setData(Map<String, String> data) { this.data = data != null ? data : new HashMap<>(); }

    public String data(String key) { return data.get(key); }
    public Factor data(String key, String value) { data.put(key, value); return this; }

    public Long getCounter() { return counter; }
    public void setCounter(Long counter) { this.counter = counter; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getLastUsedAt() { return lastUsedAt; }
    public void setLastUsedAt(Instant lastUsedAt) { this.lastUsedAt = lastUsedAt; }

    public boolean isActive() { return FactorStatus.ACTIVE.equals(status); }
}
