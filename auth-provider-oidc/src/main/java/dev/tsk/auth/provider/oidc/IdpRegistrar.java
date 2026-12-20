package dev.tsk.auth.provider.oidc;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;
import org.springframework.security.config.oauth2.client.CommonOAuth2Provider;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrations;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

import static dev.tsk.auth.provider.oidc.IdpProvider.notBlank;

/**
 * Turns {@code idp.<id>.*} settings into Spring Security client registrations, so a provider needs only its client id,
 * its client secret and (unless it is built in) its OpenID configuration URL, all of which can come from environment
 * variables: {@code IDP_GOOGLE_CLIENT_ID}, {@code IDP_MICROSOFT_DISCOVERY_URL}, and so on.
 *
 * <h3>Which providers are registered</h3>
 * <ul>
 *   <li>{@code idp.<id>.enabled=false}: never, whatever else is set.</li>
 *   <li>{@code idp.<id>.enabled=true}: yes. If something it needs is missing, <b>startup fails</b> naming the setting,
 *       because a switched-on provider that silently is not there is the worst outcome.</li>
 *   <li>unset: off by default, but if the client id, the client secret and the endpoints (built in, discovery URL, or
 *       explicit) are all present, it is <b>enabled with a warning</b>: someone supplied everything it needs, so they
 *       meant it. If only some are present it stays off, with a warning naming what is missing.</li>
 * </ul>
 *
 * <h3>Where the endpoints come from</h3>
 * {@code discovery-url} if given (read once at startup; if the provider cannot be reached the provider is skipped with a
 * warning and the rest still work), else the built-in preset ({@code google}, {@code github}, {@code facebook}: no
 * network needed), else the explicit {@code authorization-uri}, {@code token-uri} and {@code user-info-uri}.
 */
public class IdpRegistrar {

    private static final Logger log = LoggerFactory.getLogger(IdpRegistrar.class);

    /** The property prefix; as environment variables, {@code IDP_}. */
    public static final String PREFIX = "idp";

    private static final Pattern ID = Pattern.compile("[a-z0-9][a-z0-9_-]*");
    private static final String WELL_KNOWN = "/.well-known/openid-configuration";
    private static final String DEFAULT_OIDC_SCOPES = "openid,email,profile";

    private enum Source { DISCOVERY, PRESET, EXPLICIT }

    private record Active(String id, IdpProvider config, Source source) {}

    private final List<Active> active = new ArrayList<>();
    private final String redirectUriTemplate;

    /**
     * @param configured    provider id to its settings
     * @param apiGatewayUrl the public URL of this API, as the provider's console must know it; the redirect URI is
     *                      {@code <apiGatewayUrl>/login/oauth2/code/<id>}. Blank means Spring's {@code {baseUrl}}, which is
     *                      taken from the incoming request (set it when a gateway hides the public host from the service)
     * @throws IllegalStateException when a provider is switched on explicitly but something it needs is missing
     */
    public IdpRegistrar(Map<String, IdpProvider> configured, String apiGatewayUrl) {
        String base = apiGatewayUrl == null || apiGatewayUrl.isBlank() ? "{baseUrl}"
                : (apiGatewayUrl.endsWith("/") ? apiGatewayUrl.substring(0, apiGatewayUrl.length() - 1) : apiGatewayUrl);
        this.redirectUriTemplate = base + "/login/oauth2/code/{registrationId}";
        new LinkedHashMap<>(configured).forEach(this::consider);
    }

    /** Reads {@code idp.*} from the environment (properties files, YAML and environment variables alike). */
    public static IdpRegistrar from(Environment env, String apiGatewayUrl) {
        Map<String, IdpProvider> configured = Binder.get(env)
                .bind(PREFIX, Bindable.mapOf(String.class, IdpProvider.class))
                .orElse(Map.of());
        return new IdpRegistrar(configured, apiGatewayUrl);
    }

    /** True when at least one provider is switched on (explicitly, or because everything it needs was given). */
    public boolean anyEnabled() {
        return !active.isEmpty();
    }

    // ── Deciding what is on ───────────────────────────────────────────────────

    private void consider(String rawId, IdpProvider cfg) {
        String id = rawId.toLowerCase(Locale.ROOT);
        if (!ID.matcher(id).matches()) {
            log.warn("[tsk-auth/idp] Ignoring provider id '{}': use lowercase letters, digits, '-' and '_'.", rawId);
            return;
        }
        Boolean flag = cfg.getEnabled();
        if (Boolean.FALSE.equals(flag)) {
            log.info("[tsk-auth/idp] {}.enabled=false: provider '{}' is not registered.", PREFIX + "." + id, id);
            return;
        }

        Source source = sourceOf(id, cfg);
        List<String> missing = missing(id, cfg, source);

        if (missing.isEmpty()) {
            if (flag == null) {
                String key = PREFIX + "." + id + ".enabled";
                log.warn("[tsk-auth/idp] {} is not set, but provider '{}' has everything it needs (client id, client secret and "
                        + "endpoints), so it is being ENABLED. Set {}=true to make that explicit, or {}=false to keep it off.",
                        key, id, key, key);
            }
            active.add(new Active(id, cfg, source));
        } else if (Boolean.TRUE.equals(flag)) {
            throw new IllegalStateException("[tsk-auth/idp] " + PREFIX + "." + id + ".enabled=true, but it is missing: "
                    + String.join(", ", prefixed(id, missing)) + ".");
        } else if (cfg.hasAnyDetail()) {
            log.warn("[tsk-auth/idp] Provider '{}' is only partly configured and stays disabled. Missing: {}. "
                    + "Set {}.enabled=true to make this a startup error.", id, String.join(", ", prefixed(id, missing)), PREFIX + "." + id);
        }
    }

    private static Source sourceOf(String id, IdpProvider cfg) {
        if (notBlank(cfg.getDiscoveryUrl())) return Source.DISCOVERY;
        if (preset(id) != null) return Source.PRESET;
        if (notBlank(cfg.getAuthorizationUri()) && notBlank(cfg.getTokenUri())
                && (notBlank(cfg.getUserInfoUri()) || notBlank(cfg.getJwkSetUri()))) return Source.EXPLICIT;
        return null;
    }

    private static List<String> missing(String id, IdpProvider cfg, Source source) {
        List<String> missing = new ArrayList<>();
        if (!notBlank(cfg.getClientId())) missing.add("client-id");
        if (!notBlank(cfg.getClientSecret())) missing.add("client-secret");
        if (source == null) missing.add("discovery-url (or authorization-uri, token-uri and user-info-uri)");
        return missing;
    }

    private static List<String> prefixed(String id, List<String> names) {
        return names.stream().map(n -> PREFIX + "." + id + "." + n).toList();
    }

    // ── Building the registrations ────────────────────────────────────────────

    /**
     * Builds one registration per enabled provider. Called once, at startup. A provider whose discovery document cannot
     * be read is skipped with a warning; it does not stop the others, or the application.
     */
    public List<ClientRegistration> buildRegistrations() {
        List<ClientRegistration> registrations = new ArrayList<>();
        for (Active a : active) {
            try {
                registrations.add(build(a));
            } catch (Exception e) {
                log.warn("[tsk-auth/idp] Failed to register provider '{}': {}. Skipping it.", a.id(), describe(e));
            }
        }
        return registrations;
    }

    private ClientRegistration build(Active a) {
        IdpProvider cfg = a.config();
        ClientRegistration.Builder b = switch (a.source()) {
            case DISCOVERY -> ClientRegistrations.fromOidcIssuerLocation(issuerOf(cfg.getDiscoveryUrl()))
                    .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
            case PRESET -> preset(a.id()).getBuilder(a.id());
            case EXPLICIT -> {
                ClientRegistration.Builder explicit = ClientRegistration.withRegistrationId(a.id())
                        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                        .authorizationUri(cfg.getAuthorizationUri().trim())
                        .tokenUri(cfg.getTokenUri().trim())
                        .userNameAttributeName(notBlank(cfg.getUserNameAttribute()) ? cfg.getUserNameAttribute().trim() : "sub");
                if (notBlank(cfg.getUserInfoUri())) explicit.userInfoUri(cfg.getUserInfoUri().trim());
                if (notBlank(cfg.getJwkSetUri())) explicit.jwkSetUri(cfg.getJwkSetUri().trim());
                yield explicit;
            }
        };

        b.registrationId(a.id())
                .clientId(cfg.getClientId().trim())
                .clientSecret(cfg.getClientSecret().trim())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri(redirectUriTemplate);

        if (notBlank(cfg.getScopes())) {
            b.scope(scopesOf(cfg.getScopes()));
        } else if (a.source() == Source.PRESET && "github".equals(a.id())) {
            // user:email lets the login read GitHub's verified addresses (GET /user/emails); the preset's own
            // read:user alone gives no verification signal and no address for a user who keeps theirs private.
            b.scope("read:user", "user:email");
        } else if (a.source() == Source.DISCOVERY || (a.source() == Source.EXPLICIT && notBlank(cfg.getJwkSetUri()))) {
            b.scope(scopesOf(DEFAULT_OIDC_SCOPES));
        }
        // Presets already carry their own name and scopes ("Google", "GitHub", "Facebook").

        if (notBlank(cfg.getDisplayName())) {
            b.clientName(cfg.getDisplayName().trim());
        } else if (a.source() != Source.PRESET) {
            b.clientName(capitalise(a.id()));
        }
        return b.build();
    }

    /** The message plus the deepest cause: Spring's own "Unable to resolve Configuration" alone does not say why. */
    private static String describe(Throwable e) {
        Throwable root = e;
        while (root.getCause() != null && root.getCause() != root) root = root.getCause();
        return root == e ? String.valueOf(e.getMessage())
                : e.getMessage() + " (" + root.getClass().getSimpleName() + ": " + root.getMessage() + ")";
    }

    /** {@code https://host/.well-known/openid-configuration} or the bare issuer {@code https://host}: both give the issuer. */
    static String issuerOf(String discoveryUrl) {
        String url = discoveryUrl.trim();
        if (url.endsWith("/")) url = url.substring(0, url.length() - 1);
        return url.endsWith(WELL_KNOWN) ? url.substring(0, url.length() - WELL_KNOWN.length()) : url;
    }

    static String[] scopesOf(String scopes) {
        return scopes.trim().split("[,\\s]+");
    }

    private static CommonOAuth2Provider preset(String id) {
        return switch (id) {
            case "google" -> CommonOAuth2Provider.GOOGLE;
            case "github" -> CommonOAuth2Provider.GITHUB;
            case "facebook" -> CommonOAuth2Provider.FACEBOOK;
            default -> null;
        };
    }

    private static String capitalise(String id) {
        return id.substring(0, 1).toUpperCase(Locale.ROOT) + id.substring(1);
    }
}
