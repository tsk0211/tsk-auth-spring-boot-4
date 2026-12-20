package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.core.port.*;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Part of {@link AuthAutoConfiguration}: API base path, sign-in methods and the auth cookies. */
@Configuration(proxyBeanMethods = false)
class AuthApiBasicsConfiguration {

    // ── API base path ────────────────────────────────────────────────────────────

    /** The base path every {@code TskAuthApi} is mounted under; static so the security rules can use it early. */
    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.core.api.ApiPaths.class)
    public static dev.tsk.auth.core.api.ApiPaths tskAuthApiPaths(org.springframework.core.env.Environment env) {
        return dev.tsk.auth.core.api.ApiPaths.of(env.getProperty(dev.tsk.auth.core.api.ApiPaths.PROPERTY));
    }

    @Bean
    @org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication(
            type = org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication.Type.SERVLET)
    @org.springframework.boot.autoconfigure.condition.ConditionalOnClass(
            name = "org.springframework.web.servlet.config.annotation.WebMvcConfigurer")
    public static ApiPathPrefixConfigurer tskAuthApiPathPrefix(org.springframework.core.env.Environment env) {
        return new ApiPathPrefixConfigurer(
                dev.tsk.auth.core.api.ApiPaths.of(env.getProperty(dev.tsk.auth.core.api.ApiPaths.PROPERTY)));
    }

    // ── Sign-in methods ──────────────────────────────────────────────────────────

    /** Which ways a user can sign in: their password, if any, plus every linked external provider. */
    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.core.account.SignInMethods.class)
    public dev.tsk.auth.core.account.SignInMethods tskSignInMethods(
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.port.CredentialStore> credentials,
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.port.IdentityStore> identities) {
        return new dev.tsk.auth.core.account.SignInMethods(credentials.getIfAvailable(), identities.getIfAvailable());
    }

    // ── Cookies ──────────────────────────────────────────────────────────────────

    /**
     * The one definition of the refresh and session-id cookies, built from {@code tsk.auth.cookie.*}. Login, refresh,
     * logout, account deletion and OAuth2 login all take it from here. An unset path follows the API base path.
     */
    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.core.util.AuthCookies.class)
    public dev.tsk.auth.core.util.AuthCookies tskAuthCookies(AuthProperties props, dev.tsk.auth.core.api.ApiPaths api) {
        AuthProperties.Cookie c = props.getCookie();
        String path = c.getPath() == null || c.getPath().isBlank() ? (api.base().isEmpty() ? "/" : api.base()) : c.getPath().trim();
        String idPath = c.getSessionIdPath() == null || c.getSessionIdPath().isBlank() ? path : c.getSessionIdPath().trim();
        return new dev.tsk.auth.core.util.AuthCookies(c.getName(), c.getSessionIdName(), path, idPath,
                c.isSecure(), c.getSameSite(), c.getDomain());
    }
}
