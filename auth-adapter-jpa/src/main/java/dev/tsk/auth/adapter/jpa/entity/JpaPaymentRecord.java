package dev.tsk.auth.adapter.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.Version;

import java.time.Instant;

/**
 * One payment of tsk-payments ({@code tsk_payment}, migration V23). Plain columns, no tsk-payments types, so the entity
 * loads even when tsk-payments is absent. {@code version} makes every status change conditional: two events racing for
 * the same payment can't both win.
 */
@Entity
@Table(name = "tsk_payment", indexes = {
        @Index(name = "idx_tsk_payment_order",   columnList = "provider,provider_order_id", unique = true),
        @Index(name = "idx_tsk_payment_gateway", columnList = "provider,provider_payment_id"),
        @Index(name = "idx_tsk_payment_buyer",   columnList = "buyer_id,created_at"),
        @Index(name = "idx_tsk_payment_status",  columnList = "status,expires_at")
})
public class JpaPaymentRecord {

    @Id
    @Column(name = "id", updatable = false, nullable = false, length = 36)
    private String id;
    @Version
    @Column(name = "version", nullable = false)
    private long version;
    @Column(name = "buyer_id", nullable = false, length = 200)
    private String buyerId;
    @Column(name = "item_type", nullable = false, length = 80)
    private String itemType;
    @Column(name = "item_id", nullable = false, length = 200)
    private String itemId;
    @Column(name = "quantity", nullable = false)
    private int quantity;
    @Column(name = "title", length = 300)
    private String title;
    @Column(name = "currency", nullable = false, length = 3)
    private String currency;
    @Column(name = "amount_minor", nullable = false)
    private long amountMinor;
    @Column(name = "flow", nullable = false, length = 20)
    private String flow;
    @Column(name = "methods", length = 200)
    private String methods;
    @Column(name = "provider", nullable = false, length = 40)
    private String provider;
    @Column(name = "mode", nullable = false, length = 10)
    private String mode;
    @Column(name = "provider_order_id", length = 200)
    private String providerOrderId;
    @Column(name = "provider_payment_id", length = 200)
    private String providerPaymentId;
    @Column(name = "status", nullable = false, length = 20)
    private String status;
    @Column(name = "checkout_url", length = 1000)
    private String checkoutUrl;
    @Column(name = "qr_image_url", length = 1000)
    private String qrImageUrl;
    @Column(name = "expires_at")
    private Instant expiresAt;
    @Column(name = "created_at", nullable = false)
    private Instant createdAt;
    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;
    @Column(name = "failure_reason", length = 200)
    private String failureReason;
    @Column(name = "granted", nullable = false)
    private boolean granted;
    @Column(name = "attributes", columnDefinition = "TEXT")
    private String attributes;

    public String getId()                            { return id; }
    public void setId(String v)                      { this.id = v; }
    public long getVersion()                         { return version; }
    public String getBuyerId()                       { return buyerId; }
    public void setBuyerId(String v)                 { this.buyerId = v; }
    public String getItemType()                      { return itemType; }
    public void setItemType(String v)                { this.itemType = v; }
    public String getItemId()                        { return itemId; }
    public void setItemId(String v)                  { this.itemId = v; }
    public int getQuantity()                         { return quantity; }
    public void setQuantity(int v)                   { this.quantity = v; }
    public String getTitle()                         { return title; }
    public void setTitle(String v)                   { this.title = v; }
    public String getCurrency()                      { return currency; }
    public void setCurrency(String v)                { this.currency = v; }
    public long getAmountMinor()                     { return amountMinor; }
    public void setAmountMinor(long v)               { this.amountMinor = v; }
    public String getFlow()                          { return flow; }
    public void setFlow(String v)                    { this.flow = v; }
    public String getMethods()                       { return methods; }
    public void setMethods(String v)                 { this.methods = v; }
    public String getProvider()                      { return provider; }
    public void setProvider(String v)                { this.provider = v; }
    public String getMode()                          { return mode; }
    public void setMode(String v)                    { this.mode = v; }
    public String getProviderOrderId()               { return providerOrderId; }
    public void setProviderOrderId(String v)         { this.providerOrderId = v; }
    public String getProviderPaymentId()             { return providerPaymentId; }
    public void setProviderPaymentId(String v)       { this.providerPaymentId = v; }
    public String getStatus()                        { return status; }
    public void setStatus(String v)                  { this.status = v; }
    public String getCheckoutUrl()                   { return checkoutUrl; }
    public void setCheckoutUrl(String v)             { this.checkoutUrl = v; }
    public String getQrImageUrl()                    { return qrImageUrl; }
    public void setQrImageUrl(String v)              { this.qrImageUrl = v; }
    public Instant getExpiresAt()                    { return expiresAt; }
    public void setExpiresAt(Instant v)              { this.expiresAt = v; }
    public Instant getCreatedAt()                    { return createdAt; }
    public void setCreatedAt(Instant v)              { this.createdAt = v; }
    public Instant getUpdatedAt()                    { return updatedAt; }
    public void setUpdatedAt(Instant v)              { this.updatedAt = v; }
    public String getFailureReason()                 { return failureReason; }
    public void setFailureReason(String v)           { this.failureReason = v; }
    public boolean isGranted()                       { return granted; }
    public void setGranted(boolean v)                { this.granted = v; }
    public String getAttributes()                    { return attributes; }
    public void setAttributes(String v)              { this.attributes = v; }

    @Override
    public String toString() {
        return "JpaPaymentRecord{id=" + id + ", status=" + status + ", provider=" + provider + "}";
    }
}
