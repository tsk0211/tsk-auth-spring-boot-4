package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.repository.JpaEmailOutboxRepository;
import dev.tsk.email.outbox.EmailOutboxStore;
import dev.tsk.email.outbox.testing.EmailOutboxStoreContract;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * The outbox contract on H2. No test transaction: each store call commits on its own, as in an application, so the
 * concurrent-claim check sees real row locking.
 */
@DataJpaTest(properties = "spring.flyway.enabled=false")
@ContextConfiguration(classes = {JpaStoreTestConfig.class, JpaEmailOutboxStoreTest.Store.class})
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class JpaEmailOutboxStoreTest extends EmailOutboxStoreContract {

    @TestConfiguration
    static class Store {
        @Bean
        JpaEmailOutboxStore jpaEmailOutboxStore(JpaEmailOutboxRepository repo) {
            return new JpaEmailOutboxStore(repo);
        }
    }

    @Autowired JpaEmailOutboxRepository repo;
    @Autowired JpaEmailOutboxStore jpaStore;

    @Override
    protected EmailOutboxStore newStore() {
        repo.deleteAllInBatch();
        return jpaStore;
    }
}
