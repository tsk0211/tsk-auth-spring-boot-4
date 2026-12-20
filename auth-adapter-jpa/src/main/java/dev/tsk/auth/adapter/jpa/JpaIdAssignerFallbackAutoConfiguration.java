package dev.tsk.auth.adapter.jpa;

import dev.tsk.auth.core.id.IdAssigner;
import jakarta.persistence.EntityManager;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingClass;
import org.springframework.context.annotation.Bean;

/**
 * Id generation for a service that uses {@code auth-adapter-jpa} <b>without</b> the full starter (for example a
 * downstream service that only reads roles and relationships). The adapter's stores need an {@link IdAssigner}; the
 * starter ({@code auth-autoconfigure}) normally provides a configurable one. Without it, startup used to fail with
 * {@code required a bean of type 'IdAssigner'}.
 *
 * <p>Kept in its own auto-configuration, ordered <b>after</b> the starter, so the starter's own bean is seen first and
 * this fallback only applies when there is none. It must not be merged into {@link JpaAdapterAutoConfiguration}: that
 * class has to stay ahead of the starter so the adapter's {@code UserType} (which finds the application's own user
 * class) takes precedence over the starter's plain {@code BaseUser} fallback.
 */
@AutoConfiguration(afterName = "dev.tsk.auth.autoconfigure.AuthAutoConfiguration")
@ConditionalOnClass(EntityManager.class)
@ConditionalOnMissingClass("org.springframework.data.mongodb.core.MongoTemplate")
public class JpaIdAssignerFallbackAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(IdAssigner.class)
    public IdAssigner jpaIdAssigner() {
        return IdAssigner.withDefaults();
    }
}
