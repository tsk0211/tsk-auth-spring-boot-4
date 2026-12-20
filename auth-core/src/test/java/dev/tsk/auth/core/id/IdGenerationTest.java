package dev.tsk.auth.core.id;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class IdGenerationTest {

    private final TskIdGenerator generator = new TskIdGenerator();

    @Test
    void upperCaseIdHasPrefixAlphabetAndLength() {
        IdSpec spec = IdSpec.of("US", IdCase.UPPER);
        String id = generator.generate(spec);

        assertThat(id).startsWith("US").hasSize(2 + 9 + 32).matches("[0-9A-Z]+");
        assertThat(IdFormat.matches(spec, id)).isTrue();
    }

    @Test
    void lowerCaseIdAndPrefixAreLowerCase() {
        IdSpec spec = IdSpec.of("ls", IdCase.LOWER);
        String id = generator.generate(spec);

        assertThat(id).startsWith("ls").matches("[0-9a-z]+").hasSize(2 + 9 + 32);
    }

    @Test
    void mixedCaseUsesBothCasesAndAShorterTimeToken() {
        IdSpec spec = IdSpec.of("XY");
        assertThat(spec.timeLength()).isEqualTo(8);
        assertThat(generator.generate(spec)).hasSize(2 + 8 + 32).matches("[0-9A-Za-z]+");
    }

    @Test
    void randomLengthIsConfigurable() {
        IdSpec spec = new IdSpec("AB", IdCase.UPPER, 40);
        assertThat(generator.generate(spec)).hasSize(2 + 9 + 40);
    }

    @Test
    void prefixIsUsedExactlyAsWritten() {
        assertThat(generator.generate(IdSpec.of("aB", IdCase.UPPER))).startsWith("aB");
    }

    @Test
    void createdAtRecoversTheGenerationTime() {
        long now = 1_759_500_000_123L;
        TskIdGenerator fixed = new TskIdGenerator(TskIdGenerator.BUILT_IN_TIME_KEY, () -> now);
        for (IdCase c : IdCase.values()) {
            IdSpec spec = IdSpec.of("ZZ", c);
            String id = fixed.generate(spec);
            assertThat(fixed.createdAt(spec, id)).contains(Instant.ofEpochMilli(now));
        }
    }

    @Test
    void timeIsNotVisibleAndDiffersBetweenIdsMadeAtTheSameInstant() {
        TskIdGenerator fixed = new TskIdGenerator(TskIdGenerator.BUILT_IN_TIME_KEY, () -> 1_759_500_000_123L);
        IdSpec spec = IdSpec.of("US", IdCase.UPPER);
        Set<String> fronts = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            String id = fixed.generate(spec);
            fronts.add(id.substring(2, 2 + spec.timeFrontLength()));
            assertThat(id).doesNotContain("1759500000123");
        }
        // Same millisecond, yet the masked front varies: the leading digits give nothing away.
        assertThat(fronts.size()).isGreaterThan(150);
    }

    @Test
    void aDifferentTimeKeyCannotRecoverTheTimeButTheIdStaysValid() {
        long now = 1_759_500_000_123L;
        TskIdGenerator a = new TskIdGenerator(TskIdGenerator.BUILT_IN_TIME_KEY, () -> now);
        TskIdGenerator b = new TskIdGenerator("another-time-key-16".getBytes(), () -> now);
        IdSpec spec = IdSpec.of("US", IdCase.UPPER);
        String id = a.generate(spec);

        assertThat(b.isValid(spec, id)).isTrue();
        assertThat(b.createdAt(spec, id)).isNotEqualTo(java.util.Optional.of(Instant.ofEpochMilli(now)));
    }

    @Test
    void invalidIdsAreRejected() {
        IdSpec spec = IdSpec.of("US", IdCase.UPPER);
        String id = generator.generate(spec);

        assertThat(generator.isValid(spec, null)).isFalse();
        assertThat(generator.isValid(spec, id.substring(1))).isFalse();
        assertThat(generator.isValid(spec, "XX" + id.substring(2))).isFalse();
        assertThat(generator.isValid(spec, id.toLowerCase())).isFalse();
        assertThat(generator.isValid(spec, id + "A")).isFalse();
        assertThat(generator.createdAt(spec, "nonsense")).isEmpty();
    }

    @Test
    void tooLittleRandomnessIsRefused() {
        assertThatThrownBy(() -> new IdSpec("US", IdCase.UPPER, 12)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> IdSpec.of("TOOLONG")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> IdSpec.of("")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> IdSpec.of("A-")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void everyCharacterOfTheAlphabetEventuallyAppears() {
        IdSpec spec = IdSpec.of("US", IdCase.UPPER);
        Set<Character> seen = new HashSet<>();
        for (int i = 0; i < 400; i++) {
            for (char c : generator.generate(spec).substring(2 + spec.timeFrontLength()).toCharArray()) seen.add(c);
        }
        assertThat(seen).hasSize(36);
    }

    @Test
    void noDuplicatesAcrossThreads() throws Exception {
        int threads = 12;
        int perThread = 100_000;
        IdSpec spec = IdSpec.of("US", IdCase.UPPER);
        Set<String> all = ConcurrentHashMap.newKeySet();
        AtomicLong duplicates = new AtomicLong();
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch go = new CountDownLatch(1);
        long start = System.nanoTime();
        for (int t = 0; t < threads; t++) {
            pool.submit(() -> {
                go.await();
                for (int i = 0; i < perThread; i++) {
                    if (!all.add(generator.generate(spec))) duplicates.incrementAndGet();
                }
                return null;
            });
        }
        go.countDown();
        pool.shutdown();
        assertThat(pool.awaitTermination(2, java.util.concurrent.TimeUnit.MINUTES)).isTrue();
        long ms = (System.nanoTime() - start) / 1_000_000;

        assertThat(duplicates.get()).isZero();
        assertThat(all).hasSize(threads * perThread);
        System.out.println("[id-throughput] " + (threads * perThread) + " ids on " + threads
                + " threads in " + ms + " ms (" + (threads * perThread * 1000L / Math.max(ms, 1)) + " ids/s)");
    }

    // ── annotation + assigner ────────────────────────────────────────────────────────

    static class Account {
        @GeneratedId(prefix = "US", letters = IdCase.UPPER)
        private String id;
        String getId() { return id; }
    }

    static class PremiumAccount extends Account { }

    static class OverriddenAccount extends Account {
        @GeneratedId(prefix = "cu", letters = IdCase.LOWER)
        private String id;
    }

    static class GetterAnnotated {
        private String key;
        @GeneratedId(prefix = "GK", letters = IdCase.UPPER)
        public String getKey() { return key; }
        public void setKey(String key) { this.key = key; }
    }

    static class NoAnnotation { String id; }

    @Test
    void assignerSetsAnEmptyIdOnlyOnce() {
        IdAssigner ids = new IdAssigner(generator);
        Account account = ids.assign(new Account());

        assertThat(account.getId()).startsWith("US").hasSize(43);
        String first = account.getId();
        ids.assign(account);
        assertThat(account.getId()).isEqualTo(first);
    }

    @Test
    void subclassInheritsTheAnnotationAndCanOverrideIt() {
        IdAssigner ids = new IdAssigner(generator);

        assertThat(ids.assign(new PremiumAccount()).getId()).startsWith("US");
        assertThat(ids.specOf(OverriddenAccount.class).prefix()).isEqualTo("cu");
    }

    @Test
    void getterAnnotationIsSupported() {
        IdAssigner ids = new IdAssigner(generator);
        assertThat(ids.assign(new GetterAnnotated()).getKey()).startsWith("GK");
    }

    @Test
    void assignerValidatesAndDecodesByClass() {
        IdAssigner ids = new IdAssigner(new TskIdGenerator(TskIdGenerator.BUILT_IN_TIME_KEY, () -> 1_700_000_000_000L));
        String id = ids.generate(Account.class);

        assertThat(ids.isValid(Account.class, id)).isTrue();
        assertThat(ids.isValid(Account.class, "ls" + id.substring(2))).isFalse();
        assertThat(ids.createdAt(Account.class, id)).contains(Instant.ofEpochMilli(1_700_000_000_000L));
    }

    @Test
    void unannotatedClassFailsClearly() {
        assertThatThrownBy(() -> new IdAssigner(generator).assign(new NoAnnotation()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("@GeneratedId");
    }
}
