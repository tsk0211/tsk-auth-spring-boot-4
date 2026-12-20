package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.controller.AccountFactorsApi;
import dev.tsk.auth.autoconfigure.controller.TskAccountFactorsController;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.mfa.BackupCodes;
import dev.tsk.auth.core.mfa.FactorService;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.port.TotpSecretEncryptor;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.provider.MfaProvider;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

import java.util.List;

/**
 * Second-factor wiring: the shared backup codes, the {@link FactorService} over every {@link MfaProvider}
 * bean, and the default {@link AccountFactorsApi}.
 *
 * <p>A separate auto-configuration, ordered after the stores and after {@link AuthAutoConfiguration}
 * (which provides the {@code TotpSecretEncryptor}) and the provider modules, so their beans exist when the
 * {@code @ConditionalOnBean} checks run (see the note on {@link AuthAutoConfiguration}).
 */
@AutoConfiguration(after = AuthAutoConfiguration.class, afterName = {
        "dev.tsk.auth.adapter.jpa.JpaAdapterAutoConfiguration",
        "dev.tsk.auth.adapter.mongo.MongoAdapterAutoConfiguration",
        "dev.tsk.auth.provider.totp.TotpAutoConfiguration",
        "dev.tsk.auth.mailer.MailerAutoConfiguration",
        "dev.tsk.auth.provider.sms.SmsAutoConfiguration",
        "dev.tsk.auth.provider.webauthn.WebAuthnAutoConfiguration"})
@ConditionalOnBean({ FactorStore.class, UserStore.class, CredentialStore.class, TotpSecretEncryptor.class })
public class MfaAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(BackupCodes.class)
    public BackupCodes backupCodes(CredentialStore credentialStore, TotpSecretEncryptor encryptor) {
        return new BackupCodes(credentialStore, encryptor);
    }

    @Bean
    @ConditionalOnMissingBean(FactorService.class)
    public FactorService factorService(FactorStore factorStore, UserStore userStore, CredentialStore credentialStore,
                                       BackupCodes backupCodes, List<MfaProvider> providers,
                                       ObjectProvider<IdAssigner> ids,
                                       ObjectProvider<dev.tsk.auth.core.port.RateLimiter> rateLimiter,
                                       ObjectProvider<dev.tsk.auth.autoconfigure.AuthProperties> props) {
        FactorService service = new FactorService(factorStore, userStore, credentialStore, backupCodes, providers);
        ids.ifAvailable(service::setIds);
        // The cap on SMS/email codes needs a limiter and the settings; a context without them simply has no cap.
        dev.tsk.auth.core.port.RateLimiter limiter = rateLimiter.getIfAvailable();
        dev.tsk.auth.autoconfigure.AuthProperties settings = props.getIfAvailable();
        if (limiter != null && settings != null) {
            service.setSendLimit(limiter, settings.getSession().getMfaMaxSends(), settings.getSession().getMfaSendWindow());
        }
        return service;
    }

    @Bean
    @ConditionalOnMissingBean(AccountFactorsApi.class)
    public TskAccountFactorsController accountFactorsController(FactorService factorService, UserStore userStore,
                                                                    ObjectProvider<AuthEventPublisher> events,
                                                                    ObjectProvider<ClientIpExtractor> ipExtractor) {
        return new TskAccountFactorsController(factorService, userStore,
                events.getIfAvailable(), ipExtractor.getIfAvailable());
    }
}
