package dev.tsk.payments.autoconfigure;

import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.model.PaymentMode;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * {@code tsk.payments.*}. Everything is off until {@code enabled: true} and at least one provider is enabled. Gateway keys
 * live under each provider's own prefix ({@code tsk.payments.razorpay.*}, {@code tsk.payments.stripe.*}).
 * <pre>
 * tsk.payments:
 *   enabled: false
 *   mode: test                     # test | live: keys must match, so test and real money never mix
 *   default-provider: razorpay     # used when no routing rule matches
 *   routing:                       # first match wins; '*' or empty matches anything
 *     - { currency: INR, provider: razorpay }
 *     - { method: UPI, provider: razorpay }
 *     - { currency: '*', provider: stripe }
 *   failover: false                # true: if a gateway refuses to open an order, try the next match (never after a timeout)
 *   default-currency: INR
 *   methods: [UPI, CARD, NET_BANKING, WALLET, EMI, PAY_LATER, BANK_TRANSFER]
 *   checkout: { expiry: 30m, success-url: , failure-url: , max-open-per-buyer: 5 }
 *   qr: { enabled: true, expiry: 15m }
 *   store: auto                    # auto (a store bean from jpa or mongo) | memory (tests only) | jpa | mongo
 *   base-path: /tsk/payments
 *   webhook: { path: /tsk/payments/webhook, tolerance: 5m, max-body-size: 65536, processing-timeout: 5m, gateway-recheck: true }
 *   expiry-job: { enabled: true, interval: 1m, batch-size: 100 }
 *   refunds: { revoke-on-partial: false, revoke-on-dispute: true }
 *   runtime-toggle: true           # admins may switch new payments off and on while the application runs
 *   admin: { enabled: false, authorities: [] }
 * </pre>
 */
@ConfigurationProperties(prefix = "tsk.payments")
public class TskPaymentsProperties {

    private boolean enabled;
    private PaymentMode mode = PaymentMode.TEST;
    private String defaultProvider;
    private List<Route> routing = new ArrayList<>();
    private boolean failover;
    private String defaultCurrency = "INR";
    private Set<PaymentMethod> methods = EnumSet.allOf(PaymentMethod.class);
    private String store = "auto";
    private String basePath = "/tsk/payments";
    private boolean runtimeToggle = true;
    private final Checkout checkout = new Checkout();
    private final Qr qr = new Qr();
    private final Gateway gateway = new Gateway();
    private final Webhook webhook = new Webhook();
    private final ExpiryJob expiryJob = new ExpiryJob();
    private final Refunds refunds = new Refunds();
    private final Admin admin = new Admin();

    public boolean isEnabled()                         { return enabled; }
    public void setEnabled(boolean v)                  { this.enabled = v; }
    public PaymentMode getMode()                       { return mode; }
    public void setMode(PaymentMode v)                 { this.mode = v; }
    public String getDefaultProvider()                 { return defaultProvider; }
    public void setDefaultProvider(String v)           { this.defaultProvider = v; }
    public List<Route> getRouting()                    { return routing; }
    public void setRouting(List<Route> v)              { this.routing = v == null ? new ArrayList<>() : v; }
    public boolean isFailover()                        { return failover; }
    public void setFailover(boolean v)                 { this.failover = v; }
    public String getDefaultCurrency()                 { return defaultCurrency; }
    public void setDefaultCurrency(String v)           { this.defaultCurrency = v; }
    public Set<PaymentMethod> getMethods()             { return methods; }
    public void setMethods(Set<PaymentMethod> v)       { this.methods = v; }
    public String getStore()                           { return store; }
    public void setStore(String v)                     { this.store = v; }
    public String getBasePath()                        { return basePath; }
    public void setBasePath(String v)                  { this.basePath = v; }
    public boolean isRuntimeToggle()                   { return runtimeToggle; }
    public void setRuntimeToggle(boolean v)            { this.runtimeToggle = v; }
    public Checkout getCheckout()                      { return checkout; }
    public Qr getQr()                                  { return qr; }
    public Gateway getGateway()                        { return gateway; }
    public Webhook getWebhook()                        { return webhook; }
    public ExpiryJob getExpiryJob()                    { return expiryJob; }
    public Refunds getRefunds()                        { return refunds; }
    public Admin getAdmin()                            { return admin; }

    /** One routing rule. Empty or {@code *} matches anything. */
    public static class Route {
        private String currency;
        private PaymentMethod method;
        private PaymentFlow flow;
        private String provider;

        public String getCurrency()                    { return currency; }
        public void setCurrency(String v)              { this.currency = v; }
        public PaymentMethod getMethod()               { return method; }
        public void setMethod(PaymentMethod v)         { this.method = v; }
        public PaymentFlow getFlow()                   { return flow; }
        public void setFlow(PaymentFlow v)             { this.flow = v; }
        public String getProvider()                    { return provider; }
        public void setProvider(String v)              { this.provider = v; }
    }

    public static class Checkout {
        private Duration expiry = Duration.ofMinutes(30);
        private String successUrl;
        private String failureUrl;
        private int maxOpenPerBuyer = 5;

        public Duration getExpiry()                    { return expiry; }
        public void setExpiry(Duration v)              { this.expiry = v; }
        public String getSuccessUrl()                  { return successUrl; }
        public void setSuccessUrl(String v)            { this.successUrl = v; }
        public String getFailureUrl()                  { return failureUrl; }
        public void setFailureUrl(String v)            { this.failureUrl = v; }
        public int getMaxOpenPerBuyer()                { return maxOpenPerBuyer; }
        public void setMaxOpenPerBuyer(int v)          { this.maxOpenPerBuyer = v; }
    }

    public static class Qr {
        private boolean enabled = true;
        private Duration expiry = Duration.ofMinutes(15);

        public boolean isEnabled()                     { return enabled; }
        public void setEnabled(boolean v)              { this.enabled = v; }
        public Duration getExpiry()                    { return expiry; }
        public void setExpiry(Duration v)              { this.expiry = v; }
    }

    /** Timeouts for calls to the gateways. */
    public static class Gateway {
        private Duration connectTimeout = Duration.ofSeconds(5);
        private Duration readTimeout = Duration.ofSeconds(20);

        public Duration getConnectTimeout()            { return connectTimeout; }
        public void setConnectTimeout(Duration v)      { this.connectTimeout = v; }
        public Duration getReadTimeout()               { return readTimeout; }
        public void setReadTimeout(Duration v)         { this.readTimeout = v; }
    }

    public static class Webhook {
        private String path = "/tsk/payments/webhook";
        private Duration tolerance = Duration.ofMinutes(5);
        private int maxBodySize = 65_536;
        private Duration processingTimeout = Duration.ofMinutes(5);
        private boolean gatewayRecheck = true;

        public String getPath()                        { return path; }
        public void setPath(String v)                  { this.path = v; }
        public Duration getTolerance()                 { return tolerance; }
        public void setTolerance(Duration v)           { this.tolerance = v; }
        public int getMaxBodySize()                    { return maxBodySize; }
        public void setMaxBodySize(int v)              { this.maxBodySize = v; }
        public Duration getProcessingTimeout()         { return processingTimeout; }
        public void setProcessingTimeout(Duration v)   { this.processingTimeout = v; }
        public boolean isGatewayRecheck()              { return gatewayRecheck; }
        public void setGatewayRecheck(boolean v)       { this.gatewayRecheck = v; }
    }

    public static class ExpiryJob {
        private boolean enabled = true;
        private Duration interval = Duration.ofMinutes(1);
        private int batchSize = 100;

        public boolean isEnabled()                     { return enabled; }
        public void setEnabled(boolean v)              { this.enabled = v; }
        public Duration getInterval()                  { return interval; }
        public void setInterval(Duration v)            { this.interval = v; }
        public int getBatchSize()                      { return batchSize; }
        public void setBatchSize(int v)                { this.batchSize = v; }
    }

    public static class Refunds {
        private boolean revokeOnPartial;
        private boolean revokeOnDispute = true;

        public boolean isRevokeOnPartial()             { return revokeOnPartial; }
        public void setRevokeOnPartial(boolean v)      { this.revokeOnPartial = v; }
        public boolean isRevokeOnDispute()             { return revokeOnDispute; }
        public void setRevokeOnDispute(boolean v)      { this.revokeOnDispute = v; }
    }

    public static class Admin {
        private boolean enabled;
        private List<String> authorities = new ArrayList<>();

        public boolean isEnabled()                     { return enabled; }
        public void setEnabled(boolean v)              { this.enabled = v; }
        public List<String> getAuthorities()           { return authorities; }
        public void setAuthorities(List<String> v)     { this.authorities = v == null ? new ArrayList<>() : v; }
    }
}
