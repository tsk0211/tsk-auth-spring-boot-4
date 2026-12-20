package dev.tsk.auth.audit;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * The audit trail ({@code tsk.auth.audit.*}). On by default; {@code tsk.auth.audit.enabled=false} makes the library
 * transparent again: nothing is recorded, no table is written, no endpoint exists.
 */
@ConfigurationProperties(prefix = "tsk.auth.audit")
public class AuditProperties {

    /** Switch the whole audit trail off. Default true. */
    private boolean enabled = true;
    /** Write each entry as one line to the logger {@code tsk.auth.audit}. Default true. */
    private boolean log = true;
    /**
     * Where entries are kept besides the log. {@code auto} (default): the JDBC table when the application has a JPA
     * datasource, the Mongo collection when it uses the Mongo adapter, otherwise the log only. {@code none}: the log only.
     * {@code db}: the JDBC table, and refuse to start without a JdbcTemplate.
     */
    private String store = "auto";
    /** Event types left out of the trail and the log (still sent to Kafka and the like). API_KEY_USED is one call per API request. */
    private List<String> exclude = new ArrayList<>(List.of("API_KEY_USED"));
    /**
     * Which endpoints without {@code @Audited} are recorded: {@code secured-mutating} (default: those with {@code @Authorize}
     * that POST, PUT, PATCH or DELETE), {@code annotated} (only {@code @Audited}) or {@code none}.
     */
    private String endpoints = "secured-mutating";
    /** The most rows one export contains. */
    private int exportMaxRows = 100_000;
    private final Async async = new Async();
    private final Retention retention = new Retention();

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean v) { this.enabled = v; }
    public boolean isLog() { return log; }
    public void setLog(boolean v) { this.log = v; }
    public String getStore() { return store; }
    public void setStore(String v) { this.store = v; }
    public List<String> getExclude() { return exclude; }
    public void setExclude(List<String> v) { this.exclude = v; }
    public String getEndpoints() { return endpoints; }
    public void setEndpoints(String v) { this.endpoints = v; }
    public int getExportMaxRows() { return exportMaxRows; }
    public void setExportMaxRows(int v) { this.exportMaxRows = v; }
    public Retention getRetention() { return retention; }
    public Async getAsync() { return async; }

    /** Writing off the request thread. */
    public static class Async {
        /** Write on a background thread (default). {@code false} writes every entry before the request returns. */
        private boolean enabled = true;
        /** Entries that may wait for the writer; a full queue never blocks a request (the entry goes to the log only). */
        private int queueSize = 10_000;
        /** Entries written to the database in one round trip. */
        private int batchSize = 200;
        /** How long the writer waits for more entries before writing what it has. */
        private long flushIntervalMs = 250;
        /** How long a clean shutdown waits for the queue to drain. */
        private long shutdownWaitMs = 10_000;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean v) { this.enabled = v; }
        public int getQueueSize() { return queueSize; }
        public void setQueueSize(int v) { this.queueSize = v; }
        public int getBatchSize() { return batchSize; }
        public void setBatchSize(int v) { this.batchSize = v; }
        public long getFlushIntervalMs() { return flushIntervalMs; }
        public void setFlushIntervalMs(long v) { this.flushIntervalMs = v; }
        public long getShutdownWaitMs() { return shutdownWaitMs; }
        public void setShutdownWaitMs(long v) { this.shutdownWaitMs = v; }
    }

    /**
     * Retention ({@code tsk.auth.audit.retention.*}): keep the last {@code months} months in the database and, once a month,
     * move the oldest month out: write it as an encrypted, signed archive file to a directory or S3 and delete it from the
     * database, or, with {@code archive.mode=none}, just delete it. <b>Off by default</b>: the table then grows without limit
     * (a warning at start-up says so).
     */
    public static class Retention {
        /** Switch retention on. Off by default. */
        private boolean enabled = false;
        /** Months kept in the database, counting back from the current month. Default 36 (three years). */
        private int months = 36;
        /** How often the job looks for a month to move out. Months are processed in order; a failure is retried at the next check. */
        private java.time.Duration checkInterval = java.time.Duration.ofHours(6);
        /** How long after start-up the first check waits. */
        private java.time.Duration startDelay = java.time.Duration.ofMinutes(1);
        private final Archive archive = new Archive();

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean v) { this.enabled = v; }
        public int getMonths() { return months; }
        public void setMonths(int v) { this.months = v; }
        public java.time.Duration getCheckInterval() { return checkInterval; }
        public void setCheckInterval(java.time.Duration v) { this.checkInterval = v; }
        public java.time.Duration getStartDelay() { return startDelay; }
        public void setStartDelay(java.time.Duration v) { this.startDelay = v; }
        public Archive getArchive() { return archive; }
    }

    /** Where the months that leave the database go. */
    public static class Archive {
        /**
         * {@code none}: the month is deleted with no backup (only its row count and a hash of its content are kept in the register);
         * {@code directory}: an archive file in a local directory; {@code s3}: an archive file in an S3 bucket.
         */
        private String mode = "none";
        /** Where the archive is built before it is stored. Default: the system temporary directory. */
        private String workDir;
        private final Encryption encryption = new Encryption();
        private final Signing signing = new Signing();
        private final Directory directory = new Directory();
        private final S3 s3 = new S3();

        public String getMode() { return mode; }
        public void setMode(String v) { this.mode = v; }
        public String getWorkDir() { return workDir; }
        public void setWorkDir(String v) { this.workDir = v; }
        public Encryption getEncryption() { return encryption; }
        public Signing getSigning() { return signing; }
        public Directory getDirectory() { return directory; }
        public S3 getS3() { return s3; }
    }

    /** The public key archives are encrypted for. Its private half is kept by whoever may read old archives (not by this application). */
    public static class Encryption {
        /** RSA public key (3072 bits or more) as PEM text, or {@code file:/path/to/public.pem}. */
        private String publicKey;
        /** Names the key in each archive, so the right private key is found when keys are rotated. Default: a fingerprint of the key. */
        private String keyId;

        public String getPublicKey() { return publicKey; }
        public void setPublicKey(String v) { this.publicKey = v; }
        public String getKeyId() { return keyId; }
        public void setKeyId(String v) { this.keyId = v; }
    }

    /** Who signs the archives. The private key is kept in a vault. */
    public static class Signing {
        /** {@code vault} (HashiCorp Vault Transit: Vault signs, the key never leaves), {@code aws-secret} (key read from AWS Secrets Manager), {@code local} (key file; development only). */
        private String provider;
        /** Names the signing key in each archive. Include a version when you rotate it. */
        private String keyId;
        /** The matching public key (PEM or {@code file:}); when set, every archive is checked against it right after signing. */
        private String publicKey;
        private final Local local = new Local();
        private final Vault vault = new Vault();
        private final AwsSecret awsSecret = new AwsSecret();

        public String getProvider() { return provider; }
        public void setProvider(String v) { this.provider = v; }
        public String getKeyId() { return keyId; }
        public void setKeyId(String v) { this.keyId = v; }
        public String getPublicKey() { return publicKey; }
        public void setPublicKey(String v) { this.publicKey = v; }
        public Local getLocal() { return local; }
        public Vault getVault() { return vault; }
        public AwsSecret getAwsSecret() { return awsSecret; }
    }

    public static class Local {
        /** PKCS#8 private key as PEM text or {@code file:/path}. Development only: a key on disk next to the application protects nothing. */
        private String privateKey;

        public String getPrivateKey() { return privateKey; }
        public void setPrivateKey(String v) { this.privateKey = v; }
    }

    public static class Vault {
        /** For example {@code https://vault.example.com:8200}. */
        private String address;
        /** The Vault token. Prefer {@code tokenFile}, which a Vault Agent renews. */
        private String token;
        /** A file holding the token, read on every call. */
        private String tokenFile;
        /** Vault Enterprise namespace. */
        private String namespace;
        /** The Transit mount. */
        private String mount = "transit";
        /** The Transit key (type ecdsa-p256). */
        private String keyName;
        /** {@code SHA256withECDSA} for an ecdsa-p256 key (default), {@code SHA256withRSA} for an RSA key. */
        private String algorithm = "SHA256withECDSA";

        public String getAddress() { return address; }
        public void setAddress(String v) { this.address = v; }
        public String getToken() { return token; }
        public void setToken(String v) { this.token = v; }
        public String getTokenFile() { return tokenFile; }
        public void setTokenFile(String v) { this.tokenFile = v; }
        public String getNamespace() { return namespace; }
        public void setNamespace(String v) { this.namespace = v; }
        public String getMount() { return mount; }
        public void setMount(String v) { this.mount = v; }
        public String getKeyName() { return keyName; }
        public void setKeyName(String v) { this.keyName = v; }
        public String getAlgorithm() { return algorithm; }
        public void setAlgorithm(String v) { this.algorithm = v; }
    }

    public static class AwsSecret {
        /** The Secrets Manager secret (name or ARN) that holds the PKCS#8 PEM private key. The application's role needs only {@code secretsmanager:GetSecretValue} on it. */
        private String secretId;
        private String region;

        public String getSecretId() { return secretId; }
        public void setSecretId(String v) { this.secretId = v; }
        public String getRegion() { return region; }
        public void setRegion(String v) { this.region = v; }
    }

    public static class Directory {
        /** The folder archive files are stored in. Put it on storage the application cannot delete from if you can. */
        private String path;

        public String getPath() { return path; }
        public void setPath(String v) { this.path = v; }
    }

    public static class S3 {
        private String bucket;
        /** Key prefix, for example {@code audit/}. */
        private String prefix = "";
        private String region;
        /** When above 0, each object is stored with S3 Object Lock in compliance mode for this many days (the bucket must have Object Lock enabled). */
        private int objectLockDays = 0;
        /** For example {@code GLACIER} or {@code DEEP_ARCHIVE}; empty keeps the bucket default. */
        private String storageClass;

        public String getBucket() { return bucket; }
        public void setBucket(String v) { this.bucket = v; }
        public String getPrefix() { return prefix; }
        public void setPrefix(String v) { this.prefix = v; }
        public String getRegion() { return region; }
        public void setRegion(String v) { this.region = v; }
        public int getObjectLockDays() { return objectLockDays; }
        public void setObjectLockDays(int v) { this.objectLockDays = v; }
        public String getStorageClass() { return storageClass; }
        public void setStorageClass(String v) { this.storageClass = v; }
    }
}
