package dev.tsk.auth.autoconfigure;

import org.springframework.boot.context.properties.ConfigurationProperties;
import dev.tsk.auth.autoconfigure.properties.SecuritySettings;
import dev.tsk.auth.autoconfigure.properties.CorsSettings;
import dev.tsk.auth.autoconfigure.properties.ClientIpSettings;
import dev.tsk.auth.autoconfigure.properties.JwtSettings;
import dev.tsk.auth.autoconfigure.properties.ApiSettings;
import dev.tsk.auth.autoconfigure.properties.IdsSettings;
import dev.tsk.auth.autoconfigure.properties.CookieSettings;
import dev.tsk.auth.autoconfigure.properties.ProvidersSettings;
import dev.tsk.auth.autoconfigure.properties.CredentialSettings;
import dev.tsk.auth.autoconfigure.properties.MfaSettings;
import dev.tsk.auth.autoconfigure.properties.OAuth2Settings;
import dev.tsk.auth.autoconfigure.properties.M2mSettings;
import dev.tsk.auth.autoconfigure.properties.GeolocationSettings;
import dev.tsk.auth.autoconfigure.properties.KafkaSettings;
import dev.tsk.auth.autoconfigure.properties.NotificationsSettings;
import dev.tsk.auth.autoconfigure.properties.SubscriptionSettings;
import dev.tsk.auth.autoconfigure.properties.ForgotPasswordSettings;
import dev.tsk.auth.autoconfigure.properties.BootstrapSettings;
import dev.tsk.auth.autoconfigure.properties.UserSettings;
import dev.tsk.auth.autoconfigure.properties.RateLimitSettings;
import dev.tsk.auth.autoconfigure.properties.UsernameFilterSettings;
import dev.tsk.auth.autoconfigure.properties.RegistrationSettings;
import dev.tsk.auth.autoconfigure.properties.SessionSettings;


/**
 * All tsk-auth configuration in one place.
 *
 * Example minimal config:
 *
 *   tsk.auth:
 *     jwt:
 *       master-secret: <base64-encoded-32-byte-key>   # openssl rand -base64 32
 *     providers:
 *       oauth2:
 *         google:
 *           client-id: ${GOOGLE_CLIENT_ID}
 *           client-secret: ${GOOGLE_CLIENT_SECRET}
 */
@ConfigurationProperties(prefix = "tsk.auth")
public class AuthProperties {

    /**
     * Public URL of this API as a login provider's console must know it, for example {@code https://api.example.com}; the
     * provider redirects the browser back to {@code <this>/login/oauth2/code/<id>}. Leave it unset and the URL is taken
     * from the incoming request, which is right unless a gateway hides the public host from this service.
     */
    private String         apiGatewayUrl;
    private User           user           = new User();
    private Api            api            = new Api();
    private Security       security       = new Security();
    private Jwt            jwt            = new Jwt();
    private Cookie         cookie         = new Cookie();
    private Ids            ids            = new Ids();
    private ClientIp       clientIp       = new ClientIp();
    private Cors           cors           = new Cors();
    private Geolocation    geolocation    = new Geolocation();
    private UsernameFilter usernameFilter = new UsernameFilter();
    private Registration   registration   = new Registration();
    private Kafka          kafka          = new Kafka();
    private Notifications  notifications  = new Notifications();
    private Subscription   subscription   = new Subscription();
    private Providers      providers      = new Providers();
    // PARKED (not implemented yet) — private Sms            sms            = new Sms();
    private ForgotPassword forgotPassword = new ForgotPassword();
    private Bootstrap      bootstrap      = new Bootstrap();
    private Session        session        = new Session();
    private RateLimit rateLimit = new RateLimit();

    public Api getApi() { return api; }
    public void setApi(Api api) { this.api = api; }

    public Security getSecurity() { return security; }
    public void setSecurity(Security security) { this.security = security; }

    public Jwt getJwt() { return jwt; }
    public void setJwt(Jwt jwt) { this.jwt = jwt; }

    public Cookie getCookie() { return cookie; }
    public void setCookie(Cookie cookie) { this.cookie = cookie; }

    public Ids getIds() { return ids; }
    public void setIds(Ids ids) { this.ids = ids; }

    public ClientIp getClientIp() { return clientIp; }
    public void setClientIp(ClientIp clientIp) { this.clientIp = clientIp; }

    public User getUser() { return user; }
    public void setUser(User v) { this.user = v; }

    public String getApiGatewayUrl() { return apiGatewayUrl; }
    public void setApiGatewayUrl(String v) { this.apiGatewayUrl = v; }

    public Providers getProviders() { return providers; }
    public void setProviders(Providers providers) { this.providers = providers; }

    public Registration getRegistration()             { return registration; }
    public void         setRegistration(Registration v) { this.registration = v; }
    public UsernameFilter getUsernameFilter()         { return usernameFilter; }
    public void           setUsernameFilter(UsernameFilter v) { this.usernameFilter = v; }
    public Geolocation  getGeolocation()             { return geolocation; }
    public void setGeolocation(Geolocation v)        { this.geolocation = v; }

    public Kafka        getKafka()                   { return kafka; }
    public void setKafka(Kafka v)                    { this.kafka = v; }

    public Notifications getNotifications()          { return notifications; }
    public void setNotifications(Notifications v)    { this.notifications = v; }

    public Subscription getSubscription()            { return subscription; }
    public void setSubscription(Subscription v)      { this.subscription = v; }

    public Cors getCors() { return cors; }
    public void setCors(Cors cors) { this.cors = cors; }

    // PARKED (not implemented yet) — public Sms getSms() { return sms; }
    // PARKED (not implemented yet) — public void setSms(Sms sms) { this.sms = sms; }

    public ForgotPassword getForgotPassword() { return forgotPassword; }
    public void setForgotPassword(ForgotPassword v) { this.forgotPassword = v; }

    public Bootstrap getBootstrap() { return bootstrap; }
    public void setBootstrap(Bootstrap v) { this.bootstrap = v; }

    public Session getSession() { return session; }
    public void setSession(Session v) { this.session = v; }

    public RateLimit getRateLimit() { return rateLimit; }
    public void setRateLimit(RateLimit v) { this.rateLimit = v; }

    // ── Nested config classes ─────────────────────────────────────────────────

    /** See {@link SecuritySettings}. */
    public static class Security extends SecuritySettings {}

    /** See {@link CorsSettings}. */
    public static class Cors extends CorsSettings {}

    /** See {@link ClientIpSettings}. */
    public static class ClientIp extends ClientIpSettings {}

    /** See {@link JwtSettings}. */
    public static class Jwt extends JwtSettings {}

    /** See {@link ApiSettings}. */
    public static class Api extends ApiSettings {}

    /** See {@link IdsSettings}. */
    public static class Ids extends IdsSettings {}

    /** See {@link CookieSettings}. */
    public static class Cookie extends CookieSettings {}

    /** See {@link ProvidersSettings}. */
    public static class Providers extends ProvidersSettings {}

    /** See {@link CredentialSettings}. */
    public static class Credential extends CredentialSettings {}

    /** See {@link MfaSettings}. */
    public static class Mfa extends MfaSettings {}

    /** See {@link OAuth2Settings}. */
    public static class OAuth2 extends OAuth2Settings {}

    // ══════════════════════════════════════════════════════════════════════
    // PARKED — NOT IMPLEMENTED YET (kept on purpose; do not delete). SAML SSO settings.
    // To bring it back: uncomment this block, the matching field + getter/setter, and the entries in
    // docs/guide/03-configuration.md, and add the provider that reads it.
    // Planned order (owner's decision): finish email (tsk-email) -> SMS + phone verification -> passwordless.
    // (Claude: if asked about the authentication roadmap, this is the place to start.)
    // ══════════════════════════════════════════════════════════════════════
    //     public static class Saml {
    //         /** Enterprise-only. Disabled by default. */
    //         private boolean enabled = false;

    //         public boolean isEnabled() { return enabled; }
    //         public void setEnabled(boolean enabled) { this.enabled = enabled; }
    //     }

    // ══════════════════════════════════════════════════════════════════════
    // PARKED — NOT IMPLEMENTED YET (kept on purpose; do not delete). Passkeys / WebAuthn and QR cross-device login settings.
    // To bring it back: uncomment this block, the matching field + getter/setter, and the entries in
    // docs/guide/03-configuration.md, and add the provider that reads it.
    // Planned order (owner's decision): finish email (tsk-email) -> SMS + phone verification -> passwordless.
    // (Claude: if asked about the authentication roadmap, this is the place to start.)
    // ══════════════════════════════════════════════════════════════════════
    //     public static class WebAuthn {
    //         private Passkeys passkeys = new Passkeys();
    //         private QrTransfer qrTransfer = new QrTransfer();

    //         public Passkeys getPasskeys() { return passkeys; }
    //         public void setPasskeys(Passkeys v) { this.passkeys = v; }

    //         public QrTransfer getQrTransfer() { return qrTransfer; }
    //         public void setQrTransfer(QrTransfer v) { this.qrTransfer = v; }

    //         public static class Passkeys {
    //             private boolean enabled = false;
    //             private String rpName = "TSK Auth";
    //             private String rpId;

    //             public boolean isEnabled() { return enabled; }
    //             public void setEnabled(boolean enabled) { this.enabled = enabled; }

    //             public String getRpName() { return rpName; }
    //             public void setRpName(String v) { this.rpName = v; }

    //             public String getRpId() { return rpId; }
    //             public void setRpId(String v) { this.rpId = v; }
    //         }

    //         public static class QrTransfer {
    //             private boolean enabled = false;
    //             private int expirySeconds = 90;

    //             public boolean isEnabled() { return enabled; }
    //             public void setEnabled(boolean enabled) { this.enabled = enabled; }

    //             public int getExpirySeconds() { return expirySeconds; }
    //             public void setExpirySeconds(int v) { this.expirySeconds = v; }
    //         }
    //     }

    /** See {@link M2mSettings}. */
    public static class M2m extends M2mSettings {}

    /** See {@link GeolocationSettings}. */
    public static class Geolocation extends GeolocationSettings {}

    /** See {@link KafkaSettings}. */
    public static class Kafka extends KafkaSettings {}

    /** See {@link NotificationsSettings}. */
    public static class Notifications extends NotificationsSettings {}

    /** See {@link SubscriptionSettings}. */
    public static class Subscription extends SubscriptionSettings {}

    /** See {@link ForgotPasswordSettings}. */
    public static class ForgotPassword extends ForgotPasswordSettings {}

    /** See {@link BootstrapSettings}. */
    public static class Bootstrap extends BootstrapSettings {}

    /** See {@link UserSettings}. */
    public static class User extends UserSettings {}

    /** See {@link RateLimitSettings}. */
    public static class RateLimit extends RateLimitSettings {}

    /** See {@link UsernameFilterSettings}. */
    public static class UsernameFilter extends UsernameFilterSettings {}

    /** See {@link RegistrationSettings}. */
    public static class Registration extends RegistrationSettings {}

    /** See {@link SessionSettings}. */
    public static class Session extends SessionSettings {}

    // ══════════════════════════════════════════════════════════════════════
    // PARKED — NOT IMPLEMENTED YET (kept on purpose; do not delete). SMS provider (Twilio) settings, needed only by SMS OTP / phone verification.
    // To bring it back: uncomment this block, the matching field + getter/setter, and the entries in
    // docs/guide/03-configuration.md, and add the provider that reads it.
    // Planned order (owner's decision): finish email (tsk-email) -> SMS + phone verification -> passwordless.
    // (Claude: if asked about the authentication roadmap, this is the place to start.)
    // ══════════════════════════════════════════════════════════════════════
    //     public static class Sms {
    //         private Twilio twilio = new Twilio();

    //         public Twilio getTwilio() { return twilio; }
    //         public void setTwilio(Twilio twilio) { this.twilio = twilio; }

    //         public static class Twilio {
    //             private String accountSid;
    //             private String authToken;
    //             private String fromNumber;

    //             public String getAccountSid() { return accountSid; }
    //             public void setAccountSid(String v) { this.accountSid = v; }

    //             public String getAuthToken() { return authToken; }
    //             public void setAuthToken(String v) { this.authToken = v; }

    //             public String getFromNumber() { return fromNumber; }
    //             public void setFromNumber(String v) { this.fromNumber = v; }
    //         }
    //     }
}
