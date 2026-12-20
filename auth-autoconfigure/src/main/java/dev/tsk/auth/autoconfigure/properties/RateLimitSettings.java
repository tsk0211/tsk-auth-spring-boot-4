package dev.tsk.auth.autoconfigure.properties;

/** Limits on public endpoints that anyone can call, counted per client IP. */
public class RateLimitSettings {
    private UsernameCheck usernameCheck = new UsernameCheck();
    private ProviderList providers = new ProviderList();

    public UsernameCheck getUsernameCheck() { return usernameCheck; }
    public void setUsernameCheck(UsernameCheck v) { this.usernameCheck = v; }

    public ProviderList getProviders() { return providers; }
    public void setProviders(ProviderList v) { this.providers = v; }

    private LoginStart loginStart = new LoginStart();

    public LoginStart getLoginStart() { return loginStart; }
    public void setLoginStart(LoginStart v) { this.loginStart = v; }

    /**
     * {@code POST /sessions} starts a login and stores a pending state, for real and unknown accounts alike, so
     * without a limit one client could fill the state store. Over the limit the answer is 429 with a
     * {@code Retry-After} header. The default leaves room for many people signing in behind one office address.
     */
    public static class LoginStart {
        /** Logins a client may start per window. 0 or less switches the limit off. */
        private int requests = 60;
        private java.time.Duration window = java.time.Duration.ofMinutes(1);

        public int getRequests() { return requests; }
        public void setRequests(int v) { this.requests = v; }

        public java.time.Duration getWindow() { return window; }
        public void setWindow(java.time.Duration v) { this.window = v; }
    }

    /**
     * {@code GET /providers} is cheap and returns nothing secret, so its limit is loose: a login page may load it on
     * every visit. Over the limit the answer is 429 with a {@code Retry-After} header.
     */
    public static class ProviderList {
        /** Calls allowed per window per client. 0 or less switches the limit off. */
        private int requests = 120;
        private java.time.Duration window = java.time.Duration.ofMinutes(1);

        public int getRequests() { return requests; }
        public void setRequests(int v) { this.requests = v; }

        public java.time.Duration getWindow() { return window; }
        public void setWindow(java.time.Duration v) { this.window = v; }
    }

    /**
     * {@code GET /usernames/{username}} tells a caller which usernames exist, as any sign-up form does, so one
     * client may only ask so often. Over the limit the answer is 429 with a {@code Retry-After} header.
     */
    public static class UsernameCheck {
        /** Checks allowed per window per client. 0 or less switches the limit off. */
        private int requests = 30;
        /** Length of the window. */
        private java.time.Duration window = java.time.Duration.ofMinutes(1);

        public int getRequests() { return requests; }
        public void setRequests(int v) { this.requests = v; }

        public java.time.Duration getWindow() { return window; }
        public void setWindow(java.time.Duration v) { this.window = v; }
    }
}
