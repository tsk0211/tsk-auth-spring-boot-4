package dev.tsk.payments.razorpay;

import dev.tsk.payments.model.PaymentMethod;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Razorpay settings, under {@code tsk.payments.razorpay}. Off by default. Keys come from properties or the environment
 * (for example {@code TSK_PAYMENTS_RAZORPAY_KEY_SECRET}) and are never logged or returned.
 */
@ConfigurationProperties(prefix = "tsk.payments.razorpay")
public class TskRazorpayProperties {

    private boolean enabled = false;
    /** Public key id ({@code rzp_test_...} or {@code rzp_live_...}); a front end may see it. */
    private String keyId;
    private String keySecret;
    /** The secret set on the webhook in the Razorpay dashboard. */
    private String webhookSecret;
    private String apiBaseUrl = "https://api.razorpay.com";
    /** Methods offered through Razorpay. */
    private Set<PaymentMethod> methods = EnumSet.of(PaymentMethod.UPI, PaymentMethod.CARD, PaymentMethod.NET_BANKING,
            PaymentMethod.WALLET, PaymentMethod.EMI, PaymentMethod.PAY_LATER);
    /** Currencies sent to Razorpay; empty means any it takes. UPI QR codes are INR only. */
    private Set<String> currencies = new LinkedHashSet<>();
    /** Single-use, fixed-amount UPI QR codes. */
    private boolean qrEnabled = true;
    /** Razorpay Subscriptions for plans the gateway renews (needs the recurring webhook URL in the dashboard). */
    private boolean recurringEnabled = true;
    /** How many billing cycles a Razorpay subscription runs before it completes; Razorpay requires a number. */
    private int recurringTotalCount = 120;

    public boolean isEnabled()                        { return enabled; }
    public void setEnabled(boolean v)                 { this.enabled = v; }
    public String getKeyId()                          { return keyId; }
    public void setKeyId(String v)                    { this.keyId = v; }
    public String getKeySecret()                      { return keySecret; }
    public void setKeySecret(String v)                { this.keySecret = v; }
    public String getWebhookSecret()                  { return webhookSecret; }
    public void setWebhookSecret(String v)            { this.webhookSecret = v; }
    public String getApiBaseUrl()                     { return apiBaseUrl; }
    public void setApiBaseUrl(String v)               { this.apiBaseUrl = v; }
    public Set<PaymentMethod> getMethods()            { return methods; }
    public void setMethods(Set<PaymentMethod> v)      { this.methods = v; }
    public Set<String> getCurrencies()                { return currencies; }
    public void setCurrencies(Set<String> v)          { this.currencies = v; }
    public boolean isQrEnabled()                      { return qrEnabled; }
    public void setQrEnabled(boolean v)               { this.qrEnabled = v; }

    public boolean isRecurringEnabled()                 { return recurringEnabled; }
    public void setRecurringEnabled(boolean v)          { this.recurringEnabled = v; }
    public int getRecurringTotalCount()                 { return recurringTotalCount; }
    public void setRecurringTotalCount(int v)           { this.recurringTotalCount = v; }
}
