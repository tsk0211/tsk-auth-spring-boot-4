package dev.tsk.auth.provider.oidc;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.oauth2.client.registration.ClientRegistration;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Registering login providers from {@code idp.<id>.*}: what is switched on, where the endpoints come from, what the
 * button says, and that all of it works from environment variables alone.
 */
class IdpRegistrarTest {

    private static final String GATEWAY = "https://api.example.com";

    private HttpServer discovery;
    private int port;
    private ListAppender<ILoggingEvent> logs;
    private Logger registrarLogger;

    @BeforeEach
    void setUp() throws Exception {
        discovery = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
        port = discovery.getAddress().getPort();
        // a Microsoft-style path issuer: .../<tenant>/v2.0
        String issuer = "http://localhost:" + port + "/tenant/v2.0";
        String doc = "{\"issuer\":\"" + issuer + "\","
                + "\"authorization_endpoint\":\"" + issuer + "/authorize\","
                + "\"token_endpoint\":\"" + issuer + "/token\","
                + "\"userinfo_endpoint\":\"" + issuer + "/userinfo\","
                + "\"jwks_uri\":\"" + issuer + "/keys\","
                + "\"response_types_supported\":[\"code\"],"
                + "\"subject_types_supported\":[\"public\"],"
                + "\"id_token_signing_alg_values_supported\":[\"RS256\"]}";
        discovery.createContext("/tenant/v2.0/.well-known/openid-configuration", exchange -> {
            byte[] body = doc.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        discovery.start();

        registrarLogger = (Logger) LoggerFactory.getLogger(IdpRegistrar.class);
        logs = new ListAppender<>();
        logs.start();
        registrarLogger.addAppender(logs);
    }

    @AfterEach
    void tearDown() {
        discovery.stop(0);
        registrarLogger.detachAppender(logs);
    }

    private String discoveryUrl() {
        return "http://localhost:" + port + "/tenant/v2.0/.well-known/openid-configuration";
    }

    private static IdpProvider provider(Boolean enabled, String clientId, String secret) {
        IdpProvider p = new IdpProvider();
        p.setEnabled(enabled);
        p.setClientId(clientId);
        p.setClientSecret(secret);
        return p;
    }

    private static IdpRegistrar registrar(String id, IdpProvider p) {
        return new IdpRegistrar(Map.of(id, p), GATEWAY);
    }

    private List<String> warnings() {
        return logs.list.stream().filter(e -> e.getLevel() == Level.WARN).map(ILoggingEvent::getFormattedMessage).toList();
    }

    // ── Built-in providers: client id and secret are enough ───────────────────

    @Test
    void googleNeedsOnlyAClientIdAndSecretAndNoNetwork() {
        List<ClientRegistration> regs = registrar("google", provider(true, "gid", "gsecret")).buildRegistrations();

        assertThat(regs).hasSize(1);
        ClientRegistration google = regs.get(0);
        assertThat(google.getRegistrationId()).isEqualTo("google");
        assertThat(google.getClientId()).isEqualTo("gid");
        assertThat(google.getClientSecret()).isEqualTo("gsecret");
        assertThat(google.getClientName()).isEqualTo("Google");
        assertThat(google.getScopes()).contains("openid", "email");
        assertThat(google.getProviderDetails().getAuthorizationUri()).startsWith("https://accounts.google.com");
        assertThat(google.getRedirectUri()).isEqualTo(GATEWAY + "/login/oauth2/code/{registrationId}");
    }

    @Test
    void withoutAGatewayUrlTheRedirectUriIsTakenFromTheRequest() {
        IdpRegistrar noGateway = new IdpRegistrar(Map.of("google", provider(true, "i", "s")), null);
        IdpRegistrar blankGateway = new IdpRegistrar(Map.of("google", provider(true, "i", "s")), "  ");

        assertThat(noGateway.buildRegistrations().get(0).getRedirectUri()).isEqualTo("{baseUrl}/login/oauth2/code/{registrationId}");
        assertThat(blankGateway.buildRegistrations().get(0).getRedirectUri()).isEqualTo("{baseUrl}/login/oauth2/code/{registrationId}");
    }

    @Test
    void aTrailingSlashOnTheGatewayUrlDoesNotDoubleUp() {
        IdpRegistrar r = new IdpRegistrar(Map.of("google", provider(true, "i", "s")), "https://api.example.com/");

        assertThat(r.buildRegistrations().get(0).getRedirectUri()).isEqualTo("https://api.example.com/login/oauth2/code/{registrationId}");
    }

    @Test
    void githubAndFacebookAreBuiltInToo() {
        Map<String, IdpProvider> both = new LinkedHashMap<>();
        both.put("github", provider(true, "h", "s"));
        both.put("facebook", provider(true, "f", "s"));

        List<ClientRegistration> regs = new IdpRegistrar(both, GATEWAY).buildRegistrations();

        assertThat(regs).extracting(ClientRegistration::getClientName).containsExactlyInAnyOrder("GitHub", "Facebook");
        assertThat(regs).extracting(ClientRegistration::getRegistrationId).containsExactlyInAnyOrder("github", "facebook");
    }

    @Test
    void githubAsksForTheEmailScopeSoVerifiedAddressesCanBeRead() {
        ClientRegistration gh = new IdpRegistrar(Map.of("github", provider(true, "h", "s")), GATEWAY).buildRegistrations().get(0);

        assertThat(gh.getScopes()).containsExactlyInAnyOrder("read:user", "user:email");
    }

    @Test
    void anOperatorsOwnScopesForGithubStillWin() {
        IdpProvider github = provider(true, "h", "s");
        github.setScopes("read:user");

        ClientRegistration gh = new IdpRegistrar(Map.of("github", github), GATEWAY).buildRegistrations().get(0);

        assertThat(gh.getScopes()).containsExactly("read:user");
    }

    // ── Any OIDC provider: plus its OpenID configuration URL ──────────────────

    @Test
    void anyOidcProviderNeedsItsOpenIdConfigurationUrlAndNothingElse() {
        IdpProvider microsoft = provider(true, "mid", "msecret");
        microsoft.setDiscoveryUrl(discoveryUrl());

        ClientRegistration reg = registrar("microsoft", microsoft).buildRegistrations().get(0);

        assertThat(reg.getRegistrationId()).isEqualTo("microsoft");
        assertThat(reg.getProviderDetails().getAuthorizationUri()).endsWith("/tenant/v2.0/authorize");
        assertThat(reg.getProviderDetails().getTokenUri()).endsWith("/tenant/v2.0/token");
        assertThat(reg.getProviderDetails().getJwkSetUri()).endsWith("/tenant/v2.0/keys");
        assertThat(reg.getScopes()).containsExactlyInAnyOrder("openid", "email", "profile");
        assertThat(reg.getRedirectUri()).isEqualTo(GATEWAY + "/login/oauth2/code/{registrationId}");
    }

    @Test
    void theBareIssuerIsAcceptedAsWellAsTheFullConfigurationUrl() {
        assertThat(IdpRegistrar.issuerOf("https://example.com/.well-known/openid-configuration")).isEqualTo("https://example.com");
        assertThat(IdpRegistrar.issuerOf("https://example.com/.well-known/openid-configuration/")).isEqualTo("https://example.com");
        assertThat(IdpRegistrar.issuerOf("https://example.com")).isEqualTo("https://example.com");
        assertThat(IdpRegistrar.issuerOf(" https://example.com/ ")).isEqualTo("https://example.com");
    }

    @Test
    void aDiscoveryUrlOverridesTheBuiltInEndpoints() {
        IdpProvider google = provider(true, "gid", "gsecret");
        google.setDiscoveryUrl(discoveryUrl());

        ClientRegistration reg = registrar("google", google).buildRegistrations().get(0);

        assertThat(reg.getProviderDetails().getAuthorizationUri()).startsWith("http://localhost:" + port);
    }

    @Test
    void scopesAreConfigurableWithCommasOrSpaces() {
        IdpProvider p = provider(true, "id", "secret");
        p.setDiscoveryUrl(discoveryUrl());
        p.setScopes("openid, email  offline_access");

        assertThat(registrar("okta", p).buildRegistrations().get(0).getScopes())
                .containsExactlyInAnyOrder("openid", "email", "offline_access");
    }

    @Test
    void aProviderWhoseDiscoveryCannotBeReachedIsSkippedAndTheOthersStillWork() {
        IdpProvider down = provider(true, "id", "secret");
        down.setDiscoveryUrl("http://localhost:1/never");
        Map<String, IdpProvider> both = new LinkedHashMap<>();
        both.put("down", down);
        both.put("google", provider(true, "gid", "gsecret"));

        List<ClientRegistration> regs = new IdpRegistrar(both, GATEWAY).buildRegistrations();

        assertThat(regs).extracting(ClientRegistration::getRegistrationId).containsExactly("google");
        assertThat(warnings()).anyMatch(w -> w.contains("Failed to register provider 'down'"));
    }

    // ── A plain OAuth2 provider with no discovery document ────────────────────

    @Test
    void aPlainOauth2ProviderNeedsItsEndpointsSpelledOut() {
        IdpProvider p = provider(true, "id", "secret");
        p.setAuthorizationUri("https://idp.example/oauth/authorize");
        p.setTokenUri("https://idp.example/oauth/token");
        p.setUserInfoUri("https://idp.example/api/me");
        p.setUserNameAttribute("id");
        p.setScopes("profile email");

        ClientRegistration reg = registrar("custom", p).buildRegistrations().get(0);

        assertThat(reg.getProviderDetails().getAuthorizationUri()).isEqualTo("https://idp.example/oauth/authorize");
        assertThat(reg.getProviderDetails().getUserInfoEndpoint().getUri()).isEqualTo("https://idp.example/api/me");
        assertThat(reg.getProviderDetails().getUserInfoEndpoint().getUserNameAttributeName()).isEqualTo("id");
        assertThat(reg.getScopes()).containsExactlyInAnyOrder("profile", "email");
    }

    // ── Display name ──────────────────────────────────────────────────────────

    @Test
    void theDisplayNameIsWhatTheButtonSays() {
        IdpProvider p = provider(true, "id", "secret");
        p.setDiscoveryUrl(discoveryUrl());
        p.setDisplayName("  Company SSO ");

        assertThat(registrar("companysso", p).buildRegistrations().get(0).getClientName()).isEqualTo("Company SSO");
    }

    @Test
    void aBuiltInProviderCanBeRenamedToo() {
        IdpProvider p = provider(true, "id", "secret");
        p.setDisplayName("Sign in with Google");

        assertThat(registrar("google", p).buildRegistrations().get(0).getClientName()).isEqualTo("Sign in with Google");
    }

    @Test
    void withoutADisplayNameABuiltInUsesItsOwnAndOthersUseTheCapitalisedId() {
        assertThat(registrar("google", provider(true, "i", "s")).buildRegistrations().get(0).getClientName()).isEqualTo("Google");
        IdpProvider p = provider(true, "id", "secret");
        p.setDiscoveryUrl(discoveryUrl());
        assertThat(registrar("okta", p).buildRegistrations().get(0).getClientName()).isEqualTo("Okta");
    }

    // ── The enabled flag ──────────────────────────────────────────────────────

    @Test
    void anExplicitFalseKeepsAProviderOffWhateverElseIsSet() {
        IdpRegistrar r = registrar("google", provider(false, "gid", "gsecret"));

        assertThat(r.anyEnabled()).isFalse();
        assertThat(r.buildRegistrations()).isEmpty();
    }

    @Test
    void anExplicitTrueRegistersWithoutAnyWarning() {
        IdpRegistrar r = registrar("google", provider(true, "gid", "gsecret"));

        assertThat(r.anyEnabled()).isTrue();
        assertThat(warnings()).isEmpty();
    }

    @Test
    void anExplicitTrueWithSomethingMissingFailsStartupNamingEachMissingSetting() {
        assertThatThrownBy(() -> registrar("google", provider(true, "gid", null)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("idp.google.enabled=true")
                .hasMessageContaining("idp.google.client-secret")
                .hasMessageNotContaining("idp.google.client-id");
        assertThatThrownBy(() -> registrar("okta", provider(true, "id", "secret")))
                .hasMessageContaining("idp.okta.discovery-url");
        assertThatThrownBy(() -> registrar("okta", provider(true, null, null)))
                .hasMessageContaining("idp.okta.client-id").hasMessageContaining("idp.okta.client-secret");
    }

    @Test
    void whenNotSetButEverythingIsThereTheProviderIsEnabledWithAWarning() {
        IdpRegistrar r = registrar("google", provider(null, "gid", "gsecret"));

        assertThat(r.anyEnabled()).isTrue();
        assertThat(r.buildRegistrations()).hasSize(1);
        assertThat(warnings()).singleElement().satisfies(w -> {
            assertThat(w).contains("idp.google.enabled is not set").contains("ENABLED");
            assertThat(w).contains("idp.google.enabled=true").contains("idp.google.enabled=false");
        });
    }

    @Test
    void whenNotSetAndSomethingIsMissingItStaysOffWithAWarningNamingWhat() {
        IdpRegistrar r = registrar("google", provider(null, "gid", null));

        assertThat(r.anyEnabled()).isFalse();
        assertThat(warnings()).singleElement().satisfies(w -> {
            assertThat(w).contains("only partly configured").contains("idp.google.client-secret");
        });
    }

    @Test
    void anEntryThatSaysNothingAtAllIsQuiet() {
        IdpRegistrar r = registrar("google", new IdpProvider());

        assertThat(r.anyEnabled()).isFalse();
        assertThat(warnings()).isEmpty();
    }

    @Test
    void anOidcProviderWithoutAnyUrlIsNotComplete() {
        IdpRegistrar r = registrar("okta", provider(null, "id", "secret"));

        assertThat(r.anyEnabled()).isFalse();
        assertThat(warnings()).singleElement().satisfies(w -> assertThat(w).contains("idp.okta.discovery-url"));
    }

    // ── Ids ───────────────────────────────────────────────────────────────────

    @Test
    void anIdThatCannotBeInAUrlPathIsIgnoredWithAWarning() {
        IdpRegistrar r = new IdpRegistrar(Map.of("bad id/../x", provider(true, "i", "s")), GATEWAY);

        assertThat(r.anyEnabled()).isFalse();
        assertThat(warnings()).singleElement().satisfies(w -> assertThat(w).contains("Ignoring provider id"));
    }

    @Test
    void idsAreLowerCased() {
        assertThat(registrar("Google", provider(true, "i", "s")).buildRegistrations().get(0).getRegistrationId()).isEqualTo("google");
    }

    // ── Reading it from the environment ───────────────────────────────────────

    @Test
    void propertiesFilesAndYamlStyleSettingsBind() {
        MockEnvironment env = new MockEnvironment()
                .withProperty("idp.google.enabled", "true")
                .withProperty("idp.google.client-id", "gid")
                .withProperty("idp.google.client-secret", "gsecret")
                .withProperty("idp.company-sso.client-id", "cid")
                .withProperty("idp.company-sso.client-secret", "csecret")
                .withProperty("idp.company-sso.discovery-url", discoveryUrl())
                .withProperty("idp.company-sso.display-name", "Company SSO");

        List<ClientRegistration> regs = IdpRegistrar.from(env, GATEWAY).buildRegistrations();

        assertThat(regs).extracting(ClientRegistration::getRegistrationId).containsExactlyInAnyOrder("google", "company-sso");
        assertThat(regs).extracting(ClientRegistration::getClientName).containsExactlyInAnyOrder("Google", "Company SSO");
    }

    @Test
    void environmentVariablesAloneAreEnough() {
        // exactly what a container would hand the process
        Map<String, Object> variables = new LinkedHashMap<>();
        variables.put("IDP_GOOGLE_ENABLED", "true");
        variables.put("IDP_GOOGLE_CLIENT_ID", "gid");
        variables.put("IDP_GOOGLE_CLIENT_SECRET", "gsecret");
        variables.put("IDP_GOOGLE_DISPLAY_NAME", "Google Workspace");
        variables.put("IDP_MICROSOFT_CLIENT_ID", "mid");
        variables.put("IDP_MICROSOFT_CLIENT_SECRET", "msecret");
        variables.put("IDP_MICROSOFT_DISCOVERY_URL", discoveryUrl());
        variables.put("IDP_MICROSOFT_DISPLAY_NAME", "Microsoft");
        variables.put("PATH", "/usr/bin");   // unrelated variables are left alone
        StandardEnvironment env = new StandardEnvironment();
        env.getPropertySources().remove(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME);
        env.getPropertySources().addLast(new SystemEnvironmentPropertySource(
                StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, variables));

        IdpRegistrar registrar = IdpRegistrar.from(env, GATEWAY);
        List<ClientRegistration> regs = registrar.buildRegistrations();

        assertThat(regs).extracting(ClientRegistration::getRegistrationId).containsExactlyInAnyOrder("google", "microsoft");
        ClientRegistration microsoft = regs.stream().filter(r -> r.getRegistrationId().equals("microsoft")).findFirst().orElseThrow();
        assertThat(microsoft.getClientId()).isEqualTo("mid");
        assertThat(microsoft.getClientName()).isEqualTo("Microsoft");
        assertThat(regs.stream().filter(r -> r.getRegistrationId().equals("google")).findFirst().orElseThrow().getClientName())
                .isEqualTo("Google Workspace");
        assertThat(warnings()).as("microsoft had everything but no flag").anyMatch(w -> w.contains("idp.microsoft.enabled is not set"));
    }

    @Test
    void anEnvironmentVariableCanSwitchAProviderOffWithoutRemovingItsCredentials() {
        Map<String, Object> variables = new LinkedHashMap<>();
        variables.put("IDP_GOOGLE_ENABLED", "false");
        variables.put("IDP_GOOGLE_CLIENT_ID", "gid");
        variables.put("IDP_GOOGLE_CLIENT_SECRET", "gsecret");
        StandardEnvironment env = new StandardEnvironment();
        env.getPropertySources().remove(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME);
        env.getPropertySources().addLast(new SystemEnvironmentPropertySource(
                StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, variables));

        assertThat(IdpRegistrar.from(env, GATEWAY).anyEnabled()).isFalse();
    }

    @Test
    void noIdpSettingsAtAllMeansNoProviders() {
        assertThat(IdpRegistrar.from(new MockEnvironment(), GATEWAY).anyEnabled()).isFalse();
    }
}
