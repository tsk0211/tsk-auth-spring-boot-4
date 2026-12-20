package dev.tsk.auth.provider.webauthn;

import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.provider.PasskeyLoginProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

import java.time.Clock;

/**
 * Registers the WebAuthn second factor when {@code tsk.auth.providers.mfa.webauthn.enabled=true}. Fails at
 * startup, with a message saying what is missing, if the relying-party id or the origins are not set: a key
 * registered under a wrong id would never work again. With {@code passkey-login.enabled=true} it also registers
 * the {@link PasskeyLoginProvider} that lets a person sign in with a passkey alone.
 */
@AutoConfiguration(afterName = {
        "dev.tsk.auth.adapter.jpa.JpaAdapterAutoConfiguration",
        "dev.tsk.auth.adapter.mongo.MongoAdapterAutoConfiguration"})
@ConditionalOnProperty(prefix = "tsk.auth.providers.mfa.webauthn", name = "enabled", havingValue = "true")
@ConditionalOnBean(FactorStore.class)
@EnableConfigurationProperties(WebAuthnProperties.class)
public class WebAuthnAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(WebAuthnMfaProvider.class)
    public WebAuthnMfaProvider tskAuthWebAuthnMfaProvider(FactorStore factors, WebAuthnProperties props) {
        if (props.getRpId() == null || props.getRpId().isBlank()) {
            throw new IllegalStateException("[tsk-auth] tsk.auth.providers.mfa.webauthn.rp-id is required when "
                    + "WebAuthn is enabled: it is the domain (no scheme or port) security keys are registered for.");
        }
        if (props.getOrigins().isEmpty()) {
            throw new IllegalStateException("[tsk-auth] tsk.auth.providers.mfa.webauthn.origins is required when "
                    + "WebAuthn is enabled: list the exact origin(s) of your frontend, e.g. https://app.example.com.");
        }
        return new WebAuthnMfaProvider(factors, props, Clock.systemUTC());
    }

    /** Sign-in with a passkey alone; on only with {@code passkey-login.enabled=true}. Needs the provider above. */
    @Bean
    @ConditionalOnMissingBean(PasskeyLoginProvider.class)
    @ConditionalOnProperty(prefix = "tsk.auth.providers.mfa.webauthn.passkey-login", name = "enabled", havingValue = "true")
    public PasskeyLoginProvider tskAuthPasskeyLoginProvider(FactorStore factors, WebAuthnProperties props,
                                                            WebAuthnMfaProvider validated) {
        return new WebAuthnPasskeyLoginProvider(factors, props, Clock.systemUTC());
    }
}
