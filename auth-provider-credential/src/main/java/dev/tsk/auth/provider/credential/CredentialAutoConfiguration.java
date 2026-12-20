package dev.tsk.auth.provider.credential;

import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Registers credential providers when:
 *  1. tsk.auth.providers.credential.enabled=true (default)
 *  2. Both UserStore and CredentialStore beans are available
 *
 * Individual providers can be disabled via properties without removing the adapter.
 */
@AutoConfiguration
@ConditionalOnProperty(prefix = "tsk.auth.providers.credential", name = "enabled",
        havingValue = "true", matchIfMissing = true)
@ConditionalOnBean({ UserStore.class, CredentialStore.class })
public class CredentialAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(PasswordAuthProvider.class)
    @ConditionalOnProperty(prefix = "tsk.auth.providers.credential", name = "allow-email-login",
            havingValue = "true", matchIfMissing = true)
    public PasswordAuthProvider passwordAuthProvider(UserStore userStore, CredentialStore credentialStore,
                                    ObjectProvider<PasswordEncoder> passwordEncoder) {
        return new PasswordAuthProvider(userStore, credentialStore, sharedEncoder(passwordEncoder));
    }

    @Bean
    @ConditionalOnMissingBean(PinAuthProvider.class)
    @ConditionalOnProperty(prefix = "tsk.auth.providers.credential", name = "allow-pin-login",
            havingValue = "true", matchIfMissing = true)
    public PinAuthProvider pinAuthProvider(UserStore userStore, CredentialStore credentialStore,
                                    ObjectProvider<PasswordEncoder> passwordEncoder) {
        return new PinAuthProvider(userStore, credentialStore, sharedEncoder(passwordEncoder));
    }

    /**
     * The application's PasswordEncoder bean (tsk-auth's auto-configuration provides one); BCrypt at cost 12, the
     * format already stored, when this module runs without it. Several encoder beans with no primary fail startup.
     */
    static PasswordEncoder sharedEncoder(ObjectProvider<PasswordEncoder> passwordEncoder) {
        return passwordEncoder.getIfAvailable(() -> new BCryptPasswordEncoder(12));
    }
}
