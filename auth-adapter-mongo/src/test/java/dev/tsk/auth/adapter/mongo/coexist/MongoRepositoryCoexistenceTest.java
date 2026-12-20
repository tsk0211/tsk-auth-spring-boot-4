package dev.tsk.auth.adapter.mongo.coexist;

import dev.tsk.auth.adapter.mongo.MongoAdapterAutoConfiguration;
import dev.tsk.auth.adapter.mongo.MongoScanAutoConfiguration;
import dev.tsk.auth.adapter.mongo.repository.MongoNotificationRepository;
import com.example.app.AppConfig;
import com.example.app.AppThing;
import com.example.app.AppThingRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.data.mongodb.test.autoconfigure.DataMongoTest;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.ContextConfiguration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * Regression: the adapter must not hide the consuming app's own Mongo repositories.
 *
 * A {@code @EnableMongoRepositories} on the adapter's auto-configuration registers a repository factory,
 * which makes Spring Boot's own DataMongoRepositoriesAutoConfiguration back off — so an application's
 * {@code MongoRepository} interfaces (here, {@link AppThingRepository}, in the separate "application"
 * package com.example.app) silently stop being registered. The adapter must contribute its package the way the JPA
 * adapter does, so both the app's and the adapter's repositories exist.
 */
@org.junit.jupiter.api.extension.ExtendWith(dev.tsk.auth.adapter.mongo.MongoTestEnvironment.class)
@DataMongoTest
@ContextConfiguration(classes = AppConfig.class)
@ImportAutoConfiguration({MongoAdapterAutoConfiguration.class, MongoScanAutoConfiguration.class})
class MongoRepositoryCoexistenceTest {

    @Autowired ApplicationContext ctx;

    @Test
    void theAppsOwnRepositoryIsStillRegistered() {
        assertEquals(1, ctx.getBeanNamesForType(AppThingRepository.class).length,
                "the application's own MongoRepository must not be hidden by the adapter");
    }

    @Test
    void theAdaptersRepositoryIsRegisteredToo() {
        assertNotNull(ctx.getBean(MongoNotificationRepository.class));
    }

    @Test
    void bothRepositoriesWork() {
        AppThingRepository repo = ctx.getBean(AppThingRepository.class);
        AppThing t = new AppThing();
        t.name = "x";
        assertEquals("x", repo.findById(repo.save(t).id).orElseThrow().name);
    }
}
