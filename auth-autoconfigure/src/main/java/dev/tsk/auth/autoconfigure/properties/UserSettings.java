package dev.tsk.auth.autoconfigure.properties;

/**
 * Baseline concurrent-session limiting — enforced at login regardless of whether
 * the subscription module (tsk.auth.subscription.enabled) is on. Subscription-plan session
 * limits, when that module IS enabled, apply on top of this as an additional, potentially
 * stricter check — the two are independent; the stricter of the two wins.
 */
/**
 * The application's own user class and the fields it adds (see {@code @Sensitive}). Write a class that extends the
 * adapter's base user and add fields: it is found by itself, and its fields are part of sign-up, the profile and
 * {@code PATCH /accounts/{id}}, unless marked sensitive.
 */
public class UserSettings {
    /**
     * Only when several classes extend the base user class: the one tsk-auth should use for accounts, as the full
     * class name or the simple name. Read by the persistence adapter.
     */
    private String type;
    /** Switch off the whole feature: only the base fields are read and written, as before. */
    private boolean customFields = true;
    /** Field names to treat as {@code @Sensitive} (never read, never written by any endpoint), for fields you cannot annotate. */
    private java.util.List<String> sensitiveFields = new java.util.ArrayList<>();
    /** Field names to show in the profile but never let a client change. */
    private java.util.List<String> readOnlyFields = new java.util.ArrayList<>();
    /**
     * What to do with a sign-up or PATCH field that is not a known, writable custom field (a typo, a sensitive field,
     * a read-only one): {@code IGNORE} (default) drops it silently, {@code REJECT} answers 400 naming it. A sensitive
     * field is reported exactly like an unknown one.
     */
    private UnknownFields unknownFields = UnknownFields.IGNORE;

    public enum UnknownFields { IGNORE, REJECT }

    public String getType() { return type; }
    public void setType(String type) { this.type = type; }

    public boolean isCustomFields() { return customFields; }
    public void setCustomFields(boolean customFields) { this.customFields = customFields; }

    public java.util.List<String> getSensitiveFields() { return sensitiveFields; }
    public void setSensitiveFields(java.util.List<String> v) { this.sensitiveFields = v; }

    public java.util.List<String> getReadOnlyFields() { return readOnlyFields; }
    public void setReadOnlyFields(java.util.List<String> v) { this.readOnlyFields = v; }

    public UnknownFields getUnknownFields() { return unknownFields; }
    public void setUnknownFields(UnknownFields v) { this.unknownFields = v; }
}
