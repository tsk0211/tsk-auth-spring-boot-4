package dev.tsk.auth.adapter.mongo;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.adapter.mongo.entity.TskMongoUser;
import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.ApiKeyStore;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.NotificationPort;
import dev.tsk.auth.core.port.OAuth2ClientStore;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.SigningKeyStore;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.data.mongodb.test.autoconfigure.DataMongoTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.TestPropertySource;

import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Loads MongoAdapterAutoConfiguration the way a consuming app would and checks the wiring: every
 * port gets a Mongo-backed bean, the property-gated m2m stores obey their switches, and — the part
 * that is easy to get wrong — the schema initializer has already created the indexes and seeded the
 * roles by the time the first store is usable.
 */
@org.junit.jupiter.api.extension.ExtendWith(dev.tsk.auth.adapter.mongo.MongoTestEnvironment.class)
@DataMongoTest
@ImportAutoConfiguration({MongoAdapterAutoConfiguration.class, MongoScanAutoConfiguration.class})
@Import(MongoAdapterAutoConfigurationTest.AppBeans.class)
@TestPropertySource(properties = "tsk.auth.providers.m2m.api-keys-enabled=true")
class MongoAdapterAutoConfigurationTest {

    @SpringBootConfiguration
    static class TestConfig {}

    /** What auth-autoconfigure normally supplies to the adapter. */
    static class AppBeans {
        @Bean IdAssigner ids() { AtomicInteger n = new AtomicInteger(); return new IdAssigner(spec -> "U-" + n.incrementAndGet()); }
        @Bean ObjectMapper objectMapper() { return new ObjectMapper(); }
    }

    @Autowired ApplicationContext ctx;

    @Test
    void everyPortHasAMongoBackedBean() {
        for (Class<?> port : new Class<?>[]{UserStore.class, UserType.class, CredentialStore.class,
                SessionStore.class, SigningKeyStore.class, RolePermissionPort.class, RelationshipPort.class,
                PolicyPort.class, NotificationPort.class}) {
            assertNotNull(ctx.getBean(port), port.getSimpleName());
        }
        assertTrue(ctx.getBean(AuthStateStore.class).getClass().getSimpleName().startsWith("Mongo"));
    }

    @Test
    void m2mStoresFollowTheirPropertySwitches() {
        assertEquals(1, ctx.getBeanNamesForType(ApiKeyStore.class).length);        // api-keys-enabled=true
        assertEquals(0, ctx.getBeanNamesForType(OAuth2ClientStore.class).length);  // client-credentials not enabled
    }

    @Test
    void defaultUserClassIsUsedAndTheStoreWorksEndToEnd() {
        BaseUser created = ctx.getBean(UserType.class).newUser();
        assertInstanceOf(TskMongoUser.class, created);

        created.setEmail("it@x.com");
        BaseUser saved = ctx.getBean(UserStore.class).save(created);
        assertNotNull(saved.getId());
        assertTrue(ctx.getBean(UserStore.class).existsByEmail("IT@X.COM"));
    }

    @Test
    void schemaWasInitializedBeforeStoresWereHandedOut() {
        // seeded roles are visible through the bean, and the unique email index is live
        assertTrue(ctx.getBean(RolePermissionPort.class).allRoles().containsAll(java.util.Set.of("OWNER", "ADMIN", "USER", "VISITOR")));
        BaseUser a = ctx.getBean(UserType.class).newUser();
        a.setEmail("dup@x.com");
        ctx.getBean(UserStore.class).save(a);
        BaseUser b = ctx.getBean(UserType.class).newUser();
        b.setEmail("DUP@x.com");
        assertThrows(org.springframework.dao.DuplicateKeyException.class, () -> ctx.getBean(UserStore.class).save(b));
    }
}
