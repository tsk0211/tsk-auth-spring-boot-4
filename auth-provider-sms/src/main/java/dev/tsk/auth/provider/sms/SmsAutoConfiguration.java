package dev.tsk.auth.provider.sms;

import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.port.SmsSender;
import dev.tsk.auth.core.util.KeyDerivation;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;

import java.time.Clock;

/**
 * Registers the SMS second factor when {@code tsk.auth.providers.mfa.sms.enabled=true} and a master secret is
 * set. The sender is the logging stub unless the app provides its own {@link SmsSender}.
 */
@AutoConfiguration(afterName = {
        "dev.tsk.auth.adapter.jpa.JpaAdapterAutoConfiguration",
        "dev.tsk.auth.adapter.mongo.MongoAdapterAutoConfiguration"})
@ConditionalOnProperty(prefix = "tsk.auth.providers.mfa.sms", name = "enabled", havingValue = "true")
@ConditionalOnProperty(prefix = "tsk.auth.jwt", name = "master-secret")
@ConditionalOnBean(FactorStore.class)
@EnableConfigurationProperties(SmsMfaProperties.class)
public class SmsAutoConfiguration {

    private static final String PURPOSE = "tsk-auth/mfa-sms-code/v1";

    @Bean
    @ConditionalOnMissingBean(SmsSender.class)
    public SmsSender tskAuthLoggingSmsSender(Environment env) {
        boolean dev = java.util.Arrays.stream(env.getActiveProfiles())
                .map(profile -> profile.toLowerCase(java.util.Locale.ROOT))
                .anyMatch(profile -> profile.equals("dev") || profile.equals("local"));
        boolean reveal = dev || env.getProperty("tsk.auth.providers.mfa.sms.log-codes", Boolean.class, false);
        return new LoggingSmsSender(reveal);
    }

    @Bean
    @ConditionalOnMissingBean(SmsMfaProvider.class)
    public SmsMfaProvider tskAuthSmsMfaProvider(FactorStore factors, SmsSender sender, SmsMfaProperties props,
                                                Environment env) {
        return new SmsMfaProvider(factors, sender, props,
                KeyDerivation.derive(env.getProperty("tsk.auth.jwt.master-secret"), PURPOSE), Clock.systemUTC());
    }
}
