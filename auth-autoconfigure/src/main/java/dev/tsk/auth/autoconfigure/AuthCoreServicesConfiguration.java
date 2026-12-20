package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.event.NoOpAuthEventPublisher;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.*;
import dev.tsk.auth.core.user.UserType;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Part of {@link AuthAutoConfiguration}: Auth events, id generation and the user type. */
@Configuration(proxyBeanMethods = false)
class AuthCoreServicesConfiguration {

    // ── Events, IDs, factories ────────────────────────────────────────────────────

    @Bean
    @ConditionalOnMissingBean(AuthEventPublisher.class)
    public AuthEventPublisher authEventPublisher() {
        return new NoOpAuthEventPublisher();
    }

    /**
     * One generator for every id the library assigns. The time key masks the generation time inside
     * ids (see TskIdGenerator); it is deliberately separate from the master secret and falls
     * back to a built-in key so ids decode the same everywhere with no configuration.
     */
    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.core.port.IdGenerator.class)
    public dev.tsk.auth.core.port.IdGenerator idGenerator(AuthProperties props) {
        String configured = props.getIds().getTimeKey();
        byte[] key = (configured == null || configured.isBlank())
                ? dev.tsk.auth.core.id.TskIdGenerator.BUILT_IN_TIME_KEY
                : java.util.Base64.getDecoder().decode(configured.trim());
        return new dev.tsk.auth.core.id.TskIdGenerator(key);
    }

    @Bean
    @ConditionalOnMissingBean(IdAssigner.class)
    public IdAssigner idAssigner(dev.tsk.auth.core.port.IdGenerator generator) {
        IdAssigner assigner = new IdAssigner(generator);
        // A wrong annotation should stop the application at startup, not fail on the first request.
        for (Class<?> model : java.util.List.of(
                BaseUser.class,
                dev.tsk.auth.core.model.AuthSessionModel.class,
                dev.tsk.auth.core.model.AuthState.class,
                dev.tsk.auth.core.model.ApiKey.class,
                dev.tsk.auth.core.model.OAuth2Client.class,
                dev.tsk.auth.core.model.EmailVerificationToken.class,
                dev.tsk.auth.core.model.AuthNotification.class)) {
            assigner.specOf(model);
        }
        return assigner;
    }

    @Bean
    @ConditionalOnMissingBean(UserType.class)
    public UserType userType() {
        // Reached only without a persistence adapter (which provides the real one): the plain base user.
        return new UserType(BaseUser.class);
    }
}
