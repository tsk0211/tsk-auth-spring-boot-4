package dev.tsk.auth.audit;

import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class AuditAutoConfigurationTest {

    /** Collects what reaches the application's own publisher. */
    private static final class Collecting implements AuthEventPublisher {
        final List<AuthEvent> seen = new ArrayList<>();
        @Override public void publish(AuthEvent event) { seen.add(event); }
    }

    private static final class MemoryStore implements AuditEventStore {
        final List<AuditEntry> entries = java.util.Collections.synchronizedList(new ArrayList<>());
        @Override public void record(AuditEntry entry) { entries.add(entry); }
        @Override public dev.tsk.auth.core.model.PageResult<AuditEntry> find(AuditQuery q) {
            return new dev.tsk.auth.core.model.PageResult<>(entries, 0, 50, entries.size());
        }
        @Override public List<AuditEntry> findAfter(AuditQuery q, java.time.Instant t, String id, int limit) { return List.of(); }
    }

    private ApplicationContextRunner runner(Collecting own) {
        return new ApplicationContextRunner()
                .withBean("events", AuthEventPublisher.class, () -> own)
                .withConfiguration(AutoConfigurations.of(AuditAutoConfiguration.class));
    }

    @Test
    void theApplicationsPublisherIsWrappedSoNothingItDidIsLost_andTheEventIsAudited() {
        Collecting own = new Collecting();
        MemoryStore store = new MemoryStore();
        runner(own).withBean(AuditEventStore.class, () -> store).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            AuthEventPublisher published = ctx.getBean(AuthEventPublisher.class);
            assertThat(published).isInstanceOf(AuditingAuthEventPublisher.class);

            published.publish(AuthEventPublisher.AuthEvent.of(EventType.USER_SUSPENDED, "U1", "ADMIN", null, null, true));

            assertThat(own.seen).hasSize(1);
            assertThat(ctx.getBean(AsyncAuditWriter.class).awaitIdle(5_000)).isTrue();
            assertThat(store.entries).extracting(AuditEventStore.AuditEntry::type).containsExactly("USER_SUSPENDED");
        });
    }

    @Test
    void apiKeyUseIsLeftOutByDefaultAndTheListIsConfigurable() {
        Collecting own = new Collecting();
        MemoryStore store = new MemoryStore();
        runner(own).withBean(AuditEventStore.class, () -> store).run(ctx -> {
            AuthEventPublisher p = ctx.getBean(AuthEventPublisher.class);
            p.publish(AuthEventPublisher.AuthEvent.of(EventType.API_KEY_USED, "U1", "API_KEY", null, null, true));
            assertThat(ctx.getBean(AsyncAuditWriter.class).awaitIdle(5_000)).isTrue();
            assertThat(store.entries).isEmpty();
            assertThat(own.seen).hasSize(1);
        });
        MemoryStore all = new MemoryStore();
        runner(new Collecting()).withBean(AuditEventStore.class, () -> all).withPropertyValues("tsk.auth.audit.exclude=TOKEN_REFRESH").run(ctx -> {
            AuthEventPublisher p = ctx.getBean(AuthEventPublisher.class);
            p.publish(AuthEventPublisher.AuthEvent.of(EventType.API_KEY_USED, "U1", "API_KEY", null, null, true));
            p.publish(AuthEventPublisher.AuthEvent.of(EventType.TOKEN_REFRESH, "U1", "local", null, null, true));
            assertThat(ctx.getBean(AsyncAuditWriter.class).awaitIdle(5_000)).isTrue();
            assertThat(all.entries).extracting(AuditEventStore.AuditEntry::type).containsExactly("API_KEY_USED");
        });
    }

    @Test
    void storeNoneKeepsTheLogButNoStoredTrail_andHidesTheReadEndpoint() {
        Collecting own = new Collecting();
        MemoryStore store = new MemoryStore();
        runner(own).withBean(AuditEventStore.class, () -> store).withPropertyValues("tsk.auth.audit.store=none").run(ctx -> {
            ctx.getBean(AuthEventPublisher.class).publish(AuthEventPublisher.AuthEvent.of(EventType.LOGOUT, "U1", "local", null, null, true));
            assertThat(ctx.getBean(AsyncAuditWriter.class).awaitIdle(5_000)).isTrue();
            assertThat(store.entries).isEmpty();
            assertThat(own.seen).hasSize(1);
            assertThat(ctx).doesNotHaveBean(dev.tsk.auth.audit.web.TskAuditController.class);
        });
    }

    @Test
    void theReadEndpointExistsOnlyWhenThereIsAStore() {
        runner(new Collecting()).run(ctx -> assertThat(ctx).doesNotHaveBean(dev.tsk.auth.audit.web.TskAuditController.class));
        runner(new Collecting()).withBean(AuditEventStore.class, MemoryStore::new).run(ctx ->
                assertThat(ctx).hasSingleBean(dev.tsk.auth.audit.web.TskAuditController.class));
    }

    @Test
    void storeDbWithoutAnyStoreStopsTheStartUp_andABogusModeToo() {
        runner(new Collecting()).withPropertyValues("tsk.auth.audit.store=db").run(ctx -> assertThat(ctx).hasFailed());
        runner(new Collecting()).withPropertyValues("tsk.auth.audit.store=bogus").run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void switchedOffNothingIsWrapped() {
        Collecting own = new Collecting();
        runner(own).withBean(AuditEventStore.class, MemoryStore::new).withPropertyValues("tsk.auth.audit.enabled=false").run(ctx -> {
            assertThat(ctx.getBean(AuthEventPublisher.class)).isNotInstanceOf(AuditingAuthEventPublisher.class);
            assertThat(ctx).doesNotHaveBean(dev.tsk.auth.audit.web.TskAuditController.class);
            // off means transparent: no writer thread, no trail bean, no role seeder, no account-activity endpoint
            assertThat(ctx).doesNotHaveBean(AsyncAuditWriter.class);
            assertThat(ctx).doesNotHaveBean(dev.tsk.auth.core.audit.AuditTrail.class);
            assertThat(ctx).doesNotHaveBean(AuditRoleSeeder.class);
            assertThat(ctx).doesNotHaveBean(dev.tsk.auth.audit.web.TskAccountActivityController.class);
        });
    }
}
