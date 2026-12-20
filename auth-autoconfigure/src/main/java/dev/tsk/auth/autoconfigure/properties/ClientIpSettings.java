package dev.tsk.auth.autoconfigure.properties;

/**
 * Proxy-aware client IP extraction.
 *
 * Example for nginx:
 *   tsk.auth.client-ip.trust-proxy: true
 *   tsk.auth.client-ip.trusted-header: X-Real-IP
 *
 * Example for CloudFlare:
 *   tsk.auth.client-ip.trust-proxy: true
 *   tsk.auth.client-ip.trusted-header: CF-Connecting-IP
 *
 * Example for AWS ALB (appends to XFF):
 *   tsk.auth.client-ip.trust-proxy: true
 *   tsk.auth.client-ip.trusted-header: X-Forwarded-For
 *
 * Default (trust-proxy: false): safe for direct internet exposure.
 * The IP stored on sessions and used for brute-force tracking is getRemoteAddr().
 */
public class ClientIpSettings {
    /**
     * When false (default): always use getRemoteAddr().
     * When true: read the configured header only when getRemoteAddr() is a trusted proxy IP.
     */
    private boolean trustProxy = false;

    /**
     * HTTP header to read for the real client IP.
     * Options: X-Forwarded-For (most common), X-Real-IP (nginx), CF-Connecting-IP (CloudFlare).
     */
    private String trustedHeader = "X-Forwarded-For";

    /**
     * Additional CIDR blocks to trust as proxy IPs (beyond RFC 1918).
     * Example: your public load balancer IPs or CloudFlare IP ranges.
     */
    private java.util.List<String> trustedProxyCidrs = new java.util.ArrayList<>();

    public boolean isTrustProxy()                       { return trustProxy; }
    public void    setTrustProxy(boolean v)             { this.trustProxy = v; }

    public String  getTrustedHeader()                   { return trustedHeader; }
    public void    setTrustedHeader(String v)           { this.trustedHeader = v; }

    public java.util.List<String> getTrustedProxyCidrs() { return trustedProxyCidrs; }
    public void setTrustedProxyCidrs(java.util.List<String> v) { this.trustedProxyCidrs = v; }
}
