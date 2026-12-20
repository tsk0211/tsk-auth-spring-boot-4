package dev.tsk.payments.stripe;

import dev.tsk.payments.model.PaymentMethod;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Stripe settings, under {@code tsk.payments.stripe}. Off by default. The secret key and webhook secret come from
 * properties or the environment and are never logged or returned.
 */
@ConfigurationProperties(prefix = "tsk.payments.stripe")
public class TskStripeProperties {

    private boolean enabled = false;
    /** Secret or restricted key ({@code sk_test_...}, {@code rk_live_...}). */
    private String apiKey;
    /** Signing secret of the webhook endpoint ({@code whsec_...}). */
    private String webhookSecret;
    private String apiBaseUrl = "https://api.stripe.com";
    /** Optional {@code Stripe-Version} header; empty uses the account's version. */
    private String apiVersion;
    /** Methods offered through Stripe, for routing. */
    private Set<PaymentMethod> methods = EnumSet.of(PaymentMethod.CARD);
    /** Stripe's own method names sent as {@code payment_method_types}; empty lets the Stripe dashboard decide. */
    private List<String> paymentMethodTypes = new ArrayList<>();
    /** Currencies sent to Stripe; empty means any. */
    private Set<String> currencies = new LinkedHashSet<>();
    /** Used when the payment has no success or cancel URL of its own. Stripe requires one. */
    private String successUrl;
    private String cancelUrl;
    /** Offer the hosted checkout page as a QR (the front end draws the QR from the checkout URL). */
    private boolean qrEnabled = true;
    /** Stripe Subscriptions for plans the gateway renews (needs the recurring webhook URL in the dashboard). */
    private boolean recurringEnabled = true;

    public boolean isEnabled()                          { return enabled; }
    public void setEnabled(boolean v)                   { this.enabled = v; }
    public String getApiKey()                           { return apiKey; }
    public void setApiKey(String v)                     { this.apiKey = v; }
    public String getWebhookSecret()                    { return webhookSecret; }
    public void setWebhookSecret(String v)              { this.webhookSecret = v; }
    public String getApiBaseUrl()                       { return apiBaseUrl; }
    public void setApiBaseUrl(String v)                 { this.apiBaseUrl = v; }
    public String getApiVersion()                       { return apiVersion; }
    public void setApiVersion(String v)                 { this.apiVersion = v; }
    public Set<PaymentMethod> getMethods()              { return methods; }
    public void setMethods(Set<PaymentMethod> v)        { this.methods = v; }
    public List<String> getPaymentMethodTypes()         { return paymentMethodTypes; }
    public void setPaymentMethodTypes(List<String> v)   { this.paymentMethodTypes = v; }
    public Set<String> getCurrencies()                  { return currencies; }
    public void setCurrencies(Set<String> v)            { this.currencies = v; }
    public String getSuccessUrl()                       { return successUrl; }
    public void setSuccessUrl(String v)                 { this.successUrl = v; }
    public String getCancelUrl()                        { return cancelUrl; }
    public void setCancelUrl(String v)                  { this.cancelUrl = v; }
    public boolean isQrEnabled()                        { return qrEnabled; }
    public void setQrEnabled(boolean v)                 { this.qrEnabled = v; }

    public boolean isRecurringEnabled()                 { return recurringEnabled; }
    public void setRecurringEnabled(boolean v)          { this.recurringEnabled = v; }
}
