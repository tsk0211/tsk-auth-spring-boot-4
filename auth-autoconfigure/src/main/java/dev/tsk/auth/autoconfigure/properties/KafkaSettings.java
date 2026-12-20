package dev.tsk.auth.autoconfigure.properties;

/**
 * Settings bound through {@link dev.tsk.auth.autoconfigure.AuthProperties.Kafka}; use that type in application code.
 */
public class KafkaSettings {
    /** Default false — enables Kafka event publishing (requires spring-kafka + broker). */
    private boolean enabled        = false;
    private String  bootstrapServers = "localhost:9092";
    private String  topic          = "auth-events";
    private String  dlqTopic       = "auth-events.DLT";
    /** Max retry attempts before sending to DLQ. */
    private int     maxRetries     = 3;
    /** Initial backoff delay in milliseconds (doubles on each retry). */
    private long    backoffMs      = 1_000;

    public boolean isEnabled()               { return enabled; }
    public void    setEnabled(boolean v)     { this.enabled = v; }

    public String getBootstrapServers()      { return bootstrapServers; }
    public void   setBootstrapServers(String v) { this.bootstrapServers = v; }

    public String getTopic()                 { return topic; }
    public void   setTopic(String v)         { this.topic = v; }

    public String getDlqTopic()              { return dlqTopic; }
    public void   setDlqTopic(String v)      { this.dlqTopic = v; }

    public int  getMaxRetries()              { return maxRetries; }
    public void setMaxRetries(int v)         { this.maxRetries = v; }

    public long getBackoffMs()               { return backoffMs; }
    public void setBackoffMs(long v)         { this.backoffMs = v; }
}
