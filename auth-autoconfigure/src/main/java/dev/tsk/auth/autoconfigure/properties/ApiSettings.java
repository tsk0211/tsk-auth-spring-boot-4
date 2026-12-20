package dev.tsk.auth.autoconfigure.properties;

/** Id generation. The time key only hides the generation time inside ids; it protects nothing else. */
public class ApiSettings {
    /**
     * Where every tsk-auth endpoint is mounted: "/v1/auth/sessions" with the value "/v1/auth". Starts with "/",
     * no trailing "/". Not applied to the fixed standards paths ("/oauth/token", "/.well-known/*"). The
     * OAuth2 browser-flow paths ("/oauth2/authorization/{id}", "/login/oauth2/code/{id}") are Spring Security's
     * and are registered with the identity providers, so they are not moved by this either.
     */
    private String basePath = dev.tsk.auth.core.api.ApiPaths.DEFAULT_BASE_PATH;

    public String getBasePath() { return basePath; }
    public void setBasePath(String basePath) { this.basePath = basePath; }
}
