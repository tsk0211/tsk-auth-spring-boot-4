package dev.tsk.auth.provider.oidc;

/**
 * The settings of one external identity provider, read from {@code idp.<id>.*}. The id is the key, so
 * {@code idp.google.client-id} configures the provider {@code google}, and as environment variables the same thing is
 * {@code IDP_GOOGLE_CLIENT_ID}. Ids from environment variables are one lowercase word (no hyphen): {@code microsoft},
 * {@code okta}, {@code companysso}.
 *
 * <p>The least you give a provider is a client id and a client secret, plus a way to find its endpoints:
 * <ul>
 *   <li><b>google, github, facebook</b> are built in: nothing more is needed.</li>
 *   <li><b>any OpenID Connect provider</b> (Microsoft, Okta, Auth0, Keycloak, Cognito, ...): its OpenID configuration
 *       URL, {@code discovery-url}, from which every endpoint is read at startup.</li>
 *   <li><b>a plain OAuth2 provider with no discovery document:</b> {@code authorization-uri}, {@code token-uri} and
 *       {@code user-info-uri} (or {@code jwk-set-uri}).</li>
 * </ul>
 */
public class IdpProvider {

    /**
     * {@code true}: register it, and fail startup if something it needs is missing. {@code false}: never register it,
     * whatever else is set. Unset (the default): off, <i>unless</i> everything it needs is present, in which case it is
     * enabled with a warning in the log.
     */
    private Boolean enabled;

    /** What a login page shows on the button ("Microsoft", "Company SSO"). Defaults to the provider's own name. */
    private String displayName;

    private String clientId;
    private String clientSecret;

    /**
     * The provider's OpenID configuration endpoint, for example
     * {@code https://login.microsoftonline.com/<tenant>/v2.0/.well-known/openid-configuration}. The bare issuer
     * ({@code https://example.com}) is accepted too. Overrides the built-in endpoints of google, github and facebook.
     */
    private String discoveryUrl;

    /** Comma- or space-separated. Defaults: {@code openid,email,profile} for discovery providers, the preset's own for built-ins. */
    private String scopes;

    /** For a plain OAuth2 provider without discovery. */
    private String authorizationUri;
    private String tokenUri;
    private String userInfoUri;
    private String jwkSetUri;

    /** The user-info attribute that identifies the person. Default {@code sub}. */
    private String userNameAttribute;

    public Boolean getEnabled() { return enabled; }
    public void setEnabled(Boolean enabled) { this.enabled = enabled; }

    public String getDisplayName() { return displayName; }
    public void setDisplayName(String displayName) { this.displayName = displayName; }

    public String getClientId() { return clientId; }
    public void setClientId(String clientId) { this.clientId = clientId; }

    public String getClientSecret() { return clientSecret; }
    public void setClientSecret(String clientSecret) { this.clientSecret = clientSecret; }

    public String getDiscoveryUrl() { return discoveryUrl; }
    public void setDiscoveryUrl(String discoveryUrl) { this.discoveryUrl = discoveryUrl; }

    public String getScopes() { return scopes; }
    public void setScopes(String scopes) { this.scopes = scopes; }

    public String getAuthorizationUri() { return authorizationUri; }
    public void setAuthorizationUri(String authorizationUri) { this.authorizationUri = authorizationUri; }

    public String getTokenUri() { return tokenUri; }
    public void setTokenUri(String tokenUri) { this.tokenUri = tokenUri; }

    public String getUserInfoUri() { return userInfoUri; }
    public void setUserInfoUri(String userInfoUri) { this.userInfoUri = userInfoUri; }

    public String getJwkSetUri() { return jwkSetUri; }
    public void setJwkSetUri(String jwkSetUri) { this.jwkSetUri = jwkSetUri; }

    public String getUserNameAttribute() { return userNameAttribute; }
    public void setUserNameAttribute(String userNameAttribute) { this.userNameAttribute = userNameAttribute; }

    /** Does this entry say anything at all about the provider besides (maybe) switching it on or off? */
    boolean hasAnyDetail() {
        return notBlank(displayName) || notBlank(clientId) || notBlank(clientSecret) || notBlank(discoveryUrl)
                || notBlank(authorizationUri) || notBlank(tokenUri) || notBlank(userInfoUri) || notBlank(jwkSetUri);
    }

    static boolean notBlank(String s) {
        return s != null && !s.isBlank();
    }
}
