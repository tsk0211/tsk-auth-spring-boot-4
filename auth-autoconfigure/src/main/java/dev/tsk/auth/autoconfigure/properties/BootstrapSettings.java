package dev.tsk.auth.autoconfigure.properties;

/**
 * Bootstrap the single root owner at startup.
 * Required when tsk.auth.security.enabled=true (the default).
 * The owner role is always OWNER — it cannot be configured otherwise.
 *
 * Startup fails if:
 *   - email or password is blank (missing config)
 *   - an OWNER already exists in the DB with a different email (identity mismatch)
 *
 * To transfer ownership: remove the current owner's row from tsk_auth_user_roles,
 * update these properties, and restart the application.
 *
 *   tsk.auth.bootstrap.owner.email:    owner@yourco.com
 *   tsk.auth.bootstrap.owner.password: ${OWNER_PASSWORD}
 */
public class BootstrapSettings {
    private Owner owner = new Owner();

    /**
     * Role assigned to a new user immediately after registration (local, OAuth2, or OIDC)
     * when no {@link dev.tsk.auth.core.port.PostRegistrationHook} bean overrides the default.
     * A user always holds exactly one role — this guarantees every new account has one from
     * the moment it's created. Set to blank to skip auto-assignment.
     */
    private String defaultRole = "USER";

    public Owner getOwner() { return owner; }
    public void setOwner(Owner v) { this.owner = v; }

    public String getDefaultRole() { return defaultRole; }
    public void setDefaultRole(String v) { this.defaultRole = v; }

    public static class Owner {
        private String email;
        private String password;

        public String getEmail() { return email; }
        public void setEmail(String v) { this.email = v; }

        public String getPassword() { return password; }
        public void setPassword(String v) { this.password = v; }
    }
}
