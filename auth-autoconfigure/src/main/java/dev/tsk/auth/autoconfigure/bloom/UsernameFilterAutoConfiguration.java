package dev.tsk.auth.autoconfigure.bloom;

import dev.tsk.auth.autoconfigure.AuthAutoConfiguration;
import dev.tsk.auth.autoconfigure.AuthProperties;
import dev.tsk.auth.core.bloom.BloomConfig;
import dev.tsk.auth.core.bloom.BloomFilter;
import dev.tsk.auth.core.bloom.InMemoryBloomFilter;
import dev.tsk.auth.core.port.UserStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.BeanFactoryAware;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import org.springframework.util.ClassUtils;

import java.util.Locale;

/**
 * The username Bloom filter: picks where it lives, wraps the application's {@link UserStore} with
 * {@link BloomFilteredUserStore}, and fills the filter from the existing users in the background after start-up.
 *
 * <p>Off with {@code tsk.auth.username-filter.enabled=false}; provide your own {@code BloomFilter} bean named
 * {@code tskUsernameBloomFilter} to use another implementation.
 */
@AutoConfiguration(after = AuthAutoConfiguration.class)
@ConditionalOnProperty(prefix = "tsk.auth.username-filter", name = "enabled", havingValue = "true", matchIfMissing = true)
public class UsernameFilterAutoConfiguration {

    private static final Logger log = LoggerFactory.getLogger(UsernameFilterAutoConfiguration.class);
    static final String FILTER_BEAN = "tskUsernameBloomFilter";

    @Bean(FILTER_BEAN)
    @ConditionalOnMissingBean(name = FILTER_BEAN)
    public BloomFilter tskUsernameBloomFilter(AuthProperties props, BeanFactory beans) {
        AuthProperties.UsernameFilter cfg = props.getUsernameFilter();
        BloomConfig size = new BloomConfig(cfg.getBits(), cfg.getHashes());   // refuses an unusable size at start-up
        String store = cfg.getStore() == null ? "auto" : cfg.getStore().trim().toLowerCase(Locale.ROOT);
        boolean redisPresent = ClassUtils.isPresent("org.springframework.data.redis.core.StringRedisTemplate",
                getClass().getClassLoader());
        boolean jdbcPresent = ClassUtils.isPresent("org.springframework.jdbc.core.JdbcTemplate", getClass().getClassLoader());

        BloomFilter filter;
        switch (store) {
            case "memory":
                filter = new InMemoryBloomFilter(size);
                break;
            case "redis":
                filter = redisPresent ? RedisFilters.create(beans, cfg.getName(), size) : null;
                if (filter == null) {
                    throw new IllegalStateException("[tsk-auth] tsk.auth.username-filter.store=redis needs spring-data-redis "
                            + "and a StringRedisTemplate bean.");
                }
                break;
            case "db":
                filter = jdbcPresent ? JdbcFilters.create(beans, cfg.getName(), size) : null;
                if (filter == null) {
                    throw new IllegalStateException("[tsk-auth] tsk.auth.username-filter.store=db needs spring-jdbc and a "
                            + "JdbcTemplate bean (and the JPA adapter's migration that creates tsk_auth_bloom_bit).");
                }
                break;
            case "auto":
                filter = redisPresent ? RedisFilters.create(beans, cfg.getName(), size) : null;
                if (filter == null) filter = new InMemoryBloomFilter(size);
                break;
            default:
                throw new IllegalStateException("[tsk-auth] tsk.auth.username-filter.store must be auto, memory, redis or db, not '"
                        + cfg.getStore() + "'.");
        }
        if (!cfg.isWarmUp() && filter instanceof InMemoryBloomFilter) {
            throw new IllegalStateException("[tsk-auth] tsk.auth.username-filter.warm-up=false cannot be used with the memory filter: "
                    + "it starts empty, so it would call every existing username free.");
        }
        log.info("[tsk-auth/bloom] Username filter: {}, {} bits ({} KiB), {} hashes; false positives about {} at 100000 usernames.",
                filter.describe(), size.bits(), size.bits() / 8 / 1024, size.hashes(),
                String.format(Locale.ROOT, "%.4f%%", size.falsePositiveRate(100_000) * 100));
        return filter;
    }

    /** Wraps every {@link UserStore} bean. Static: it must exist before the beans it processes. */
    @Bean
    public static UsernameFilterPostProcessor tskUsernameFilterPostProcessor() {
        return new UsernameFilterPostProcessor();
    }

    @Bean
    public ApplicationRunner tskUsernameFilterWarmUp(ObjectProvider<UserStore> users, AuthProperties props) {
        return new WarmUp(users, props.getUsernameFilter());
    }

    // ── wiring helpers (separate classes so Redis and JDBC are only loaded when present) ──

    static final class RedisFilters {
        private RedisFilters() {}
        static BloomFilter create(BeanFactory beans, String name, BloomConfig size) {
            org.springframework.data.redis.core.StringRedisTemplate redis =
                    beans.getBeanProvider(org.springframework.data.redis.core.StringRedisTemplate.class).getIfAvailable();
            return redis == null ? null : new RedisBloomFilter(redis, name, size);
        }
    }

    static final class JdbcFilters {
        private JdbcFilters() {}
        static BloomFilter create(BeanFactory beans, String name, BloomConfig size) {
            org.springframework.jdbc.core.JdbcTemplate jdbc =
                    beans.getBeanProvider(org.springframework.jdbc.core.JdbcTemplate.class).getIfAvailable();
            return jdbc == null ? null : new JdbcBloomFilter(jdbc, name, size);
        }
    }

    public static class UsernameFilterPostProcessor implements BeanPostProcessor, BeanFactoryAware {
        private BeanFactory beans;

        @Override
        public void setBeanFactory(BeanFactory beanFactory) throws BeansException {
            this.beans = beanFactory;
        }

        @Override
        public Object postProcessAfterInitialization(Object bean, String beanName) throws BeansException {
            if (bean instanceof UserStore store && !(bean instanceof BloomFilteredUserStore)) {
                // the filter is looked up on first use: it may depend on Redis or the database, which are not up yet
                return new BloomFilteredUserStore(store, () -> beans.getBeanProvider(BloomFilter.class).getIfAvailable());
            }
            return bean;
        }
    }

    /** Fills the filter from the existing users in the background; the filter is trusted only once this has finished. */
    static class WarmUp implements ApplicationRunner {
        private final ObjectProvider<UserStore> users;
        private final AuthProperties.UsernameFilter cfg;

        WarmUp(ObjectProvider<UserStore> users, AuthProperties.UsernameFilter cfg) {
            this.users = users;
            this.cfg = cfg;
        }

        @Override
        public void run(ApplicationArguments args) {
            UserStore store = users.getIfAvailable();
            if (!(store instanceof BloomFilteredUserStore filtered)) return;
            if (!cfg.isWarmUp()) {
                filtered.markReady();
                log.warn("[tsk-auth/bloom] warm-up is off: the username filter is trusted as it is. It must already hold every username.");
                return;
            }
            int pageSize = Math.max(1, cfg.getWarmUpPageSize());
            Thread worker = new Thread(() -> {
                try {
                    filtered.warmUp(pageSize);
                } catch (RuntimeException e) {
                    log.error("[tsk-auth/bloom] Filling the username filter failed; it stays off and every username lookup goes to the database: {}",
                            e.toString());
                }
            }, "tsk-auth-username-filter-warmup");
            worker.setDaemon(true);
            worker.start();
        }
    }
}
