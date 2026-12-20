package dev.tsk.auth.autoconfigure.properties;

/**
 * Settings bound through {@link dev.tsk.auth.autoconfigure.AuthProperties.OAuth2}; use that type in application code.
 */
public class OAuth2Settings {
    // The providers themselves (Google, GitHub, Microsoft, Okta, ...) are not here: they are set up under
    // idp.<id>.* (environment variables IDP_<ID>_*), see auth-provider-oidc's IdpRegistrar.
    private String redirectBaseUrl  = "http://localhost:4200";
    /** Value sent as the OAuth2 'prompt' parameter on every authorization redirect.
     *  Use "select_account" (default) to always show the account picker,
     *  "consent" to re-request consent, or leave blank to omit the parameter entirely. */
    private String authorizationPrompt = "select_account";
    /** Frontend page (a path on {@link #redirectBaseUrl}) for someone who tried to <b>sign up</b> with a provider but already has an account. */
    private String loginPage = "/auth/login";
    /** Frontend page for someone who tried to <b>log in</b> with a provider but has no account yet. */
    private String signupPage = "/auth/signup";

    public String getRedirectBaseUrl()  { return redirectBaseUrl; }
    public void setRedirectBaseUrl(String v)  { this.redirectBaseUrl = v; }

    public String getAuthorizationPrompt() { return authorizationPrompt; }
    public void setAuthorizationPrompt(String v) { this.authorizationPrompt = v; }

    public String getLoginPage() { return loginPage; }
    public void setLoginPage(String v) { this.loginPage = v; }

    public String getSignupPage() { return signupPage; }
    public void setSignupPage(String v) { this.signupPage = v; }
}
