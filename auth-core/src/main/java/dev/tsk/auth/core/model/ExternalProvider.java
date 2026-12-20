package dev.tsk.auth.core.model;

/**
 * An external sign-in provider that is set up and switched on, as a frontend needs to show it.
 *
 * @param id   the registration id; also the last segment of {@code /oauth2/authorization/{id}}
 * @param name what to show on the button ("Google"); falls back to the id
 * @param type {@code "oidc"} for providers that speak OpenID Connect, {@code "oauth2"} for plain OAuth2 (GitHub, Facebook)
 */
public record ExternalProvider(String id, String name, String type) {}
