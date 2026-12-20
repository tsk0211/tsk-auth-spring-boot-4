package dev.tsk.auth.autoconfigure.bloom;

import dev.tsk.auth.autoconfigure.AuthProperties;
import dev.tsk.auth.core.bloom.BloomFilter;
import dev.tsk.auth.core.bloom.InMemoryBloomFilter;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class UsernameFilterAutoConfigurationTest {

    @Configuration
    @EnableConfigurationProperties(AuthProperties.class)
    static class Props { }

    private ApplicationContextRunner runner(UserStore store) {
        return new ApplicationContextRunner()
                .withUserConfiguration(Props.class)
                .withBean("userStore", UserStore.class, () -> store)
                .withConfiguration(AutoConfigurations.of(UsernameFilterAutoConfiguration.class));
    }

    private static UserStore storeWith(String... usernames) {
        UserStore db = mock(UserStore.class);
        List<BaseUser> users = java.util.Arrays.stream(usernames).map(n -> {
            BaseUser u = new BaseUser();
            u.setId("id-" + n);
            u.setUsername(n);
            return u;
        }).toList();
        when(db.findAll(anyInt(), anyInt(), isNull())).thenAnswer(inv -> {
            int page = inv.getArgument(0);
            int size = inv.getArgument(1);
            int from = Math.min(page * size, users.size());
            return new PageResult<>(users.subList(from, Math.min(from + size, users.size())), page, size, users.size());
        });
        return db;
    }

    @Test
    void byDefaultTheUserStoreIsWrappedAndTheFilterIsInMemory() {
        runner(storeWith()).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(UserStore.class)).isInstanceOf(BloomFilteredUserStore.class);
            assertThat(ctx.getBean(UsernameFilterAutoConfiguration.FILTER_BEAN, BloomFilter.class))
                    .isInstanceOf(InMemoryBloomFilter.class);
        });
    }

    @Test
    void startUpFillsTheFilterFromTheExistingUsersThenTrustsIt() {
        runner(storeWith("alice", "bob")).run(ctx -> {
            BloomFilteredUserStore store = (BloomFilteredUserStore) ctx.getBean(UserStore.class);
            assertThat(store.isReady()).isFalse();                       // not trusted until it has been filled
            // SpringApplication calls the runners after start-up; the context runner does not, so do it here
            ctx.getBean("tskUsernameFilterWarmUp", org.springframework.boot.ApplicationRunner.class).run(null);
            long deadline = System.currentTimeMillis() + 5_000;
            while (!store.isReady() && System.currentTimeMillis() < deadline) Thread.sleep(20);

            assertThat(store.isReady()).isTrue();
            BloomFilter filter = ctx.getBean(UsernameFilterAutoConfiguration.FILTER_BEAN, BloomFilter.class);
            assertThat(filter.mightContain("alice")).isTrue();
            assertThat(filter.mightContain("bob")).isTrue();
            assertThat(filter.mightContain("someone-else")).isFalse();
        });
    }

    @Test
    void theSizeAndTheNumberOfHashesAreConfigurable() {
        runner(storeWith()).withPropertyValues("tsk.auth.username-filter.bits=65536", "tsk.auth.username-filter.hashes=3").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(UsernameFilterAutoConfiguration.FILTER_BEAN, BloomFilter.class).describe())
                    .contains("bits=65536").contains("hashes=3");
        });
    }

    @Test
    void anUnusableSizeOrStoreFailsAtStartUp() {
        runner(storeWith()).withPropertyValues("tsk.auth.username-filter.bits=12").run(ctx -> assertThat(ctx).hasFailed());
        runner(storeWith()).withPropertyValues("tsk.auth.username-filter.hashes=0").run(ctx -> assertThat(ctx).hasFailed());
        runner(storeWith()).withPropertyValues("tsk.auth.username-filter.store=bogus").run(ctx -> assertThat(ctx).hasFailed());
        // Redis / database asked for but not there: refuse loudly rather than quietly using memory
        runner(storeWith()).withPropertyValues("tsk.auth.username-filter.store=redis").run(ctx -> assertThat(ctx).hasFailed());
        runner(storeWith()).withPropertyValues("tsk.auth.username-filter.store=db").run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void anEmptyMemoryFilterWithoutWarmUpIsRefused_itWouldCallEveryTakenNameFree() {
        runner(storeWith()).withPropertyValues("tsk.auth.username-filter.warm-up=false").run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void switchedOffNothingIsWrapped() {
        runner(storeWith()).withPropertyValues("tsk.auth.username-filter.enabled=false").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(UserStore.class)).isNotInstanceOf(BloomFilteredUserStore.class);
            assertThat(ctx).doesNotHaveBean(UsernameFilterAutoConfiguration.FILTER_BEAN);
        });
    }

    @Test
    void anApplicationsOwnFilterReplacesTheDefault() {
        BloomFilter mine = new InMemoryBloomFilter(new dev.tsk.auth.core.bloom.BloomConfig(4096, 2));
        runner(storeWith()).withBean(UsernameFilterAutoConfiguration.FILTER_BEAN, BloomFilter.class, () -> mine).run(ctx ->
                assertThat(ctx.getBean(UsernameFilterAutoConfiguration.FILTER_BEAN)).isSameAs(mine));
    }
}
