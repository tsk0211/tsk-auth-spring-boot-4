package dev.tsk.auth.provider.totp;

import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.port.TotpSecretEncryptor;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

@AutoConfiguration
@ConditionalOnProperty(prefix = "tsk.auth.providers.mfa.totp", name = "enabled",
        havingValue = "true", matchIfMissing = true)
@ConditionalOnBean({ FactorStore.class, TotpSecretEncryptor.class })
@EnableConfigurationProperties(TotpProperties.class)
public class TotpAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(TotpMfaProvider.class)
    public TotpMfaProvider totpMfaProvider(FactorStore factorStore,
                                           TotpSecretEncryptor secretEncryptor,
                                           TotpProperties totpProperties) {
        return new TotpMfaProvider(factorStore, secretEncryptor, totpProperties.getIssuer());
    }
}
