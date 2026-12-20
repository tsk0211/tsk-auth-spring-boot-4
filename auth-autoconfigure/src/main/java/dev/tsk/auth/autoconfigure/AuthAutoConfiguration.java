package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.geolocation.GeoIpAutoConfiguration;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Import;

/**
 * The beans live in the imported part classes, one per area; this class only wires them together.
 *
 * M-2 fix: removed the class-level @ConditionalOnProperty(security.enabled).
 * That condition was disabling ALL auth beans (orchestrator, controller, token service, etc.)
 * when tsk.auth.security.enabled=false — not just the security chain.
 * AuthSecurityAutoConfiguration already has its own conditional and handles the
 * dev permit-all case independently via AuthDevSecurityChainConfiguration.
 *
 * Deliberately has NO @AutoConfigureAfter on TotpAutoConfiguration: this class registers
 * MasterSecretTotpEncryptor (the TotpSecretEncryptor bean), which TotpAutoConfiguration itself
 * requires via @ConditionalOnBean. Ordering this class after Totp would starve Totp of that
 * bean — see MfaAutoConfiguration for the factor service and controller that actually depend on
 * TotpAutoConfiguration's own output; it's a separate top-level auto-configuration for exactly
 * this reason (a single class can't correctly declare "before X" and "after X" at once).
 *
 * After Spring Boot's Redis auto-configuration (Boot 3 and Boot 4 names), so its StringRedisTemplate is known when the
 * Redis-backed lockout, rate limiter and state store check for it.
 */
@AutoConfiguration(afterName = {
        "org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration",
        "org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration"})
@EnableConfigurationProperties(AuthProperties.class)
@Import({
    AuthStateStoreAutoConfiguration.class,
    GeoIpAutoConfiguration.class,
    // Order matters as before the split: each part registers its beans in this order.
    AuthApiBasicsConfiguration.class,
    AuthKeysConfiguration.class,
    AuthLoginProtectionConfiguration.class,
    AuthAccountLockConfiguration.class,
    AuthCoreServicesConfiguration.class,
    AuthSessionsConfiguration.class,
    AuthRegistrationConfiguration.class,
    AuthAdminConfiguration.class,
    AuthEmailAndRecoveryConfiguration.class
})
public class AuthAutoConfiguration {
}
