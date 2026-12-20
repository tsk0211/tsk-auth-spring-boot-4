package dev.tsk.auth.autoconfigure.properties;

/**
 * CORS configuration for the security filter chain.
 * In dev mode (security.enabled=false) CORS is fully open regardless of this.
 * In prod, list the origins your frontend is served from.
 * Example: tsk.auth.cors.allowed-origins=https://app.mycompany.com
 */
public class CorsSettings {
    /**
     * Master switch for service-level CORS. Default true.
     * Set false when a gateway / ingress / API-gateway in front owns CORS,
     * so the service emits zero CORS headers and there is no duplicate header.
     */
    private boolean enabled = true;

    /**
     * Allowed origins for CORS. Defaults to common local dev ports.
     * Set to your frontend origin(s) in production.
     */
    private java.util.List<String> allowedOrigins = new java.util.ArrayList<>(
            java.util.List.of(
                    "http://localhost:4200",   // Angular
                    "http://localhost:3000",   // React / Next.js
                    "http://localhost:5173",   // Vite
                    "http://localhost:8080"    // same-origin dev
            ));

    /** HTTP methods allowed cross-origin. */
    private java.util.List<String> allowedMethods = new java.util.ArrayList<>(
            java.util.List.of("GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"));

    /** Request headers allowed cross-origin. "*" allows all. */
    private java.util.List<String> allowedHeaders = new java.util.ArrayList<>(
            java.util.List.of("*"));

    /** Whether the browser may send credentials (cookies / Authorization). */
    private boolean allowCredentials = true;

    /** Preflight cache duration in seconds. */
    private long maxAge = 3600L;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean v) { this.enabled = v; }

    public java.util.List<String> getAllowedOrigins() { return allowedOrigins; }
    public void setAllowedOrigins(java.util.List<String> v) { this.allowedOrigins = v; }

    public java.util.List<String> getAllowedMethods() { return allowedMethods; }
    public void setAllowedMethods(java.util.List<String> v) { this.allowedMethods = v; }

    public java.util.List<String> getAllowedHeaders() { return allowedHeaders; }
    public void setAllowedHeaders(java.util.List<String> v) { this.allowedHeaders = v; }

    public boolean isAllowCredentials() { return allowCredentials; }
    public void setAllowCredentials(boolean v) { this.allowCredentials = v; }

    public long getMaxAge() { return maxAge; }
    public void setMaxAge(long v) { this.maxAge = v; }
}
