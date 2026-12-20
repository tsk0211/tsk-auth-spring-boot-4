package dev.tsk.email.autoconfigure;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@code tsk.email.*}. SMTP connection details themselves live in the standard {@code spring.mail.*}
 * properties (host, port, username, password, ...). The SMTP password never lives here, so it cannot
 * leak through {@code toString()} or the actuator configprops endpoint from this class.
 *
 * <pre>
 * tsk.email:
 *   provider: smtp                 # none (default) | smtp | chain
 *   from-address: you@gmail.com    # for Gmail: must equal the authenticated account
 *   from-name: My App
 *   templates:
 *     location: /etc/myapp/email-templates   # optional folder that overrides the built-in templates
 *   branding:
 *     app-name: My App
 *     accent-color: "#2563eb"
 *     support-url: https://myapp.example.com/help
 *   identities:                    # optional: a different sender per mail type; unlisted types use from-address
 *     security:
 *       address: security@example.com
 *       from-name: My App Security
 *       reply-to: support@example.com
 *       types: VERIFY_EMAIL,PASSWORD_RESET,OTP
 * </pre>
 */
@ConfigurationProperties(prefix = "tsk.email")
public class TskEmailProperties {

    public enum Provider { NONE, SMTP, CHAIN }

    private Provider provider = Provider.NONE;
    /** {@code provider=chain}: {@code NAME[:daily-limit]} entries tried in order, e.g. {@code smtp:450,ses}. */
    private String chain = "";
    /** {@code provider=chain}: the SMTP accounts the chain names. */
    private final java.util.Map<String, Account> accounts = new java.util.LinkedHashMap<>();
    private String fromAddress;
    private String fromName = "";
    /** Store mail in the outbox and send it from background workers, with retries, so a slow mail server never delays a request. */
    private boolean async = true;
    private int threads = 2;
    private int queueCapacity = 100;
    private final Templates templates = new Templates();
    private final Branding branding = new Branding();
    private final Map<String, Identity> identities = new LinkedHashMap<>();
    private final Outbox outbox = new Outbox();
    private final Alerts alerts = new Alerts();

    public Provider getProvider() { return provider; }
    public void setProvider(Provider provider) { this.provider = provider; }
    public String getFromAddress() { return fromAddress; }
    public void setFromAddress(String fromAddress) { this.fromAddress = fromAddress; }
    public String getFromName() { return fromName; }
    public void setFromName(String fromName) { this.fromName = fromName; }
    public boolean isAsync() { return async; }
    public void setAsync(boolean async) { this.async = async; }
    public int getThreads() { return threads; }
    public void setThreads(int threads) { this.threads = threads; }
    public int getQueueCapacity() { return queueCapacity; }
    public void setQueueCapacity(int queueCapacity) { this.queueCapacity = queueCapacity; }
    public String getChain() { return chain; }
    public void setChain(String chain) { this.chain = chain == null ? "" : chain; }
    public java.util.Map<String, Account> getAccounts() { return accounts; }
    public Templates getTemplates() { return templates; }
    public Branding getBranding() { return branding; }
    public Map<String, Identity> getIdentities() { return identities; }
    public Outbox getOutbox() { return outbox; }
    public Alerts getAlerts() { return alerts; }

    /**
     * {@code tsk.email.outbox.*}: where mail waits when {@code async=true}, and how failed sends are retried.
     * {@code store} is {@code auto} (default: MongoDB when auth-adapter-mongo is present, otherwise memory),
     * {@code memory} (lost on restart, at most {@code queue-capacity} waiting; logged as a warning at startup), or
     * {@code jpa}, {@code mongo} or {@code redis}, provided by tsk-auth's auth-adapter-jpa, auth-adapter-mongo and
     * auth-cache modules. {@code threads} are the top-level {@code tsk.email.threads}.
     */
    public static class Outbox {
        private String store = "auto";
        private int maxAttempts = 6;
        private java.time.Duration initialBackoff = java.time.Duration.ofSeconds(30);
        private double multiplier = 2.0;
        private java.time.Duration maxBackoff = java.time.Duration.ofMinutes(30);
        private int batchSize = 20;
        private java.time.Duration pollInterval = java.time.Duration.ofSeconds(5);
        /** How long a worker owns a claimed message; after that another worker may send it. Longer than one send. */
        private java.time.Duration lease = java.time.Duration.ofMinutes(2);
        /** How long sent and dead entries are kept before removal. 0 keeps them. */
        private java.time.Duration retention = java.time.Duration.ofDays(7);

        public String getStore() { return store; }
        public void setStore(String store) { this.store = store == null || store.isBlank() ? "auto" : store.trim().toLowerCase(java.util.Locale.ROOT); }
        public int getMaxAttempts() { return maxAttempts; }
        public void setMaxAttempts(int maxAttempts) { this.maxAttempts = maxAttempts; }
        public java.time.Duration getInitialBackoff() { return initialBackoff; }
        public void setInitialBackoff(java.time.Duration initialBackoff) { this.initialBackoff = initialBackoff; }
        public double getMultiplier() { return multiplier; }
        public void setMultiplier(double multiplier) { this.multiplier = multiplier; }
        public java.time.Duration getMaxBackoff() { return maxBackoff; }
        public void setMaxBackoff(java.time.Duration maxBackoff) { this.maxBackoff = maxBackoff; }
        public int getBatchSize() { return batchSize; }
        public void setBatchSize(int batchSize) { this.batchSize = batchSize; }
        public java.time.Duration getPollInterval() { return pollInterval; }
        public void setPollInterval(java.time.Duration pollInterval) { this.pollInterval = pollInterval; }
        public java.time.Duration getLease() { return lease; }
        public void setLease(java.time.Duration lease) { this.lease = lease; }
        public java.time.Duration getRetention() { return retention; }
        public void setRetention(java.time.Duration retention) { this.retention = retention; }

        /**
         * How long a message stays worth sending, by type; after that it is given up on instead of retried. Entries
         * here are added to (or replace) the defaults: OTP 10m, MAGIC_LINK 15m, PASSWORD_RESET 15m, VERIFY_EMAIL 1h.
         */
        private final java.util.Map<String, java.time.Duration> expiry = new java.util.LinkedHashMap<>();
        /** For types not in {@code expiry}. 0 means they never expire. */
        private java.time.Duration defaultExpiry = java.time.Duration.ofHours(24);
        /** When the store cannot be reached, send the message once directly (in the background, without retries). */
        private boolean directSendWhenStoreFails = true;
        private final Encryption encryption = new Encryption();

        public java.util.Map<String, java.time.Duration> getExpiry() { return expiry; }
        public java.time.Duration getDefaultExpiry() { return defaultExpiry; }
        public void setDefaultExpiry(java.time.Duration defaultExpiry) { this.defaultExpiry = defaultExpiry; }
        public boolean isDirectSendWhenStoreFails() { return directSendWhenStoreFails; }
        public void setDirectSendWhenStoreFails(boolean v) { this.directSendWhenStoreFails = v; }
        public Encryption getEncryption() { return encryption; }
    }

    /**
     * {@code tsk.email.outbox.encryption.*}: encrypts stored messages (AES-256-GCM) so the store never holds a readable
     * code, link or address. Off until {@code key} is set. Rotate by moving the old key to {@code previous-keys}. Turn
     * it on while the outbox is empty: messages stored without encryption are refused once it is on.
     */
    public static class Encryption {
        /** 32 random bytes, base64 encoded ({@code openssl rand -base64 32}). The same on every instance. */
        private String key;
        private List<String> previousKeys = new ArrayList<>();

        public String getKey() { return key; }
        public void setKey(String key) { this.key = key; }
        public List<String> getPreviousKeys() { return previousKeys; }
        public void setPreviousKeys(List<String> previousKeys) { this.previousKeys = previousKeys; }

        @Override
        public String toString() { return "Encryption[key=" + (key == null ? "unset" : "set") + "]"; }
    }

    /** {@code tsk.email.alerts.*}: mail the owner about trouble with outgoing mail. Off until {@code to} is set. */
    public static class Alerts {
        private String to;
        /** At most one alert mail in this time; it carries everything collected since the last one. */
        private java.time.Duration minInterval = java.time.Duration.ofMinutes(15);
        /** How often the backlog is checked and waiting alerts are sent. */
        private java.time.Duration checkInterval = java.time.Duration.ofSeconds(30);
        /** Alert when this many messages are waiting. 0 or less switches the check off. */
        private int backlog = 20;

        public String getTo() { return to; }
        public void setTo(String to) { this.to = to; }
        public java.time.Duration getMinInterval() { return minInterval; }
        public void setMinInterval(java.time.Duration minInterval) { this.minInterval = minInterval; }
        public java.time.Duration getCheckInterval() { return checkInterval; }
        public void setCheckInterval(java.time.Duration checkInterval) { this.checkInterval = checkInterval; }
        public int getBacklog() { return backlog; }
        public void setBacklog(int backlog) { this.backlog = backlog; }
    }

    /** One sender identity and the mail types that use it. The provider must be allowed to send as {@code address}. */
    public static class Identity {
        private String address;
        private String fromName;
        private String replyTo;
        private List<String> types = new ArrayList<>();

        public String getAddress() { return address; }
        public void setAddress(String address) { this.address = address; }
        public String getFromName() { return fromName; }
        public void setFromName(String fromName) { this.fromName = fromName; }
        public String getReplyTo() { return replyTo; }
        public void setReplyTo(String replyTo) { this.replyTo = replyTo; }
        public List<String> getTypes() { return types; }
        public void setTypes(List<String> types) { this.types = types; }
    }

    /**
     * One SMTP endpoint of a chain, each with its own sender address (Gmail insists on the account's own address, SES on
     * a verified identity). Amazon SES is used through its SMTP interface. No {@code toString}, so the password cannot
     * leak through logging.
     */
    public static class Account {
        private String host;
        private int port = 587;
        private String username = "";
        private String password = "";
        private String fromAddress;
        private String fromName = "";
        private boolean auth = true;

        public String getHost() { return host; }
        public void setHost(String host) { this.host = host; }
        public int getPort() { return port; }
        public void setPort(int port) { this.port = port; }
        public String getUsername() { return username; }
        public void setUsername(String username) { this.username = username; }
        public String getPassword() { return password; }
        public void setPassword(String password) { this.password = password; }
        public String getFromAddress() { return fromAddress; }
        public void setFromAddress(String fromAddress) { this.fromAddress = fromAddress; }
        public String getFromName() { return fromName; }
        public void setFromName(String fromName) { this.fromName = fromName; }
        public boolean isAuth() { return auth; }
        public void setAuth(boolean auth) { this.auth = auth; }
    }

    public static class Templates {
        /** Folder holding KEY.subject.txt / KEY.html / KEY.txt files that override the built-in templates. */
        private String location;

        public String getLocation() { return location; }
        public void setLocation(String location) { this.location = location; }
    }

    public static class Branding {
        private String appName;
        /** CSS hex colour for the header rule and links, e.g. {@code #2563eb}. */
        private String accentColor;
        /** Optional http(s) URL shown in the footer. */
        private String supportUrl;

        public String getAppName() { return appName; }
        public void setAppName(String appName) { this.appName = appName; }
        public String getAccentColor() { return accentColor; }
        public void setAccentColor(String accentColor) { this.accentColor = accentColor; }
        public String getSupportUrl() { return supportUrl; }
        public void setSupportUrl(String supportUrl) { this.supportUrl = supportUrl; }
    }
}
