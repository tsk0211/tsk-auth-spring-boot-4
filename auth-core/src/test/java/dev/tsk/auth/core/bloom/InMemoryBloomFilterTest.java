package dev.tsk.auth.core.bloom;

import org.junit.jupiter.api.Test;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class InMemoryBloomFilterTest {

    private static final BloomConfig SIZE = new BloomConfig(1 << 20, 7);   // 1,048,576 bits = 128 KiB

    @Test
    void anAddedItemIsAlwaysFound_neverAFalseNegative() {
        BloomFilter filter = new InMemoryBloomFilter(SIZE);
        for (int i = 0; i < 20_000; i++) filter.add("user" + i);

        for (int i = 0; i < 20_000; i++) assertThat(filter.mightContain("user" + i)).as("user" + i).isTrue();
    }

    @Test
    void anEmptyFilterSaysNo_andFalsePositivesStayNearTheCalculatedRate() {
        BloomFilter filter = new InMemoryBloomFilter(SIZE);
        assertThat(filter.mightContain("anyone")).isFalse();

        for (int i = 0; i < 20_000; i++) filter.add("user" + i);
        int falsePositives = 0;
        int probes = 50_000;
        for (int i = 0; i < probes; i++) if (filter.mightContain("never-added-" + i)) falsePositives++;

        double observed = (double) falsePositives / probes;
        double expected = SIZE.falsePositiveRate(20_000);
        assertThat(observed).isLessThan(0.01);                         // well under 1%
        assertThat(observed).isLessThan(expected * 5 + 0.0005);        // and in line with the formula
    }

    @Test
    void theSizeAndHashCountDecideTheRate() {
        assertThat(new BloomConfig(1 << 20, 7).falsePositiveRate(20_000))
                .isLessThan(new BloomConfig(1 << 16, 7).falsePositiveRate(20_000));
        assertThat(BloomConfig.DEFAULT.falsePositiveRate(1_000_000)).isLessThan(0.001);
        assertThat(BloomConfig.DEFAULT.falsePositiveRate(0)).isZero();
    }

    @Test
    void positionsAreStableAndInRange_soAFilterCanBeMovedBetweenStores() {
        long[] first = SIZE.positions("alice");
        long[] second = SIZE.positions("alice");

        assertThat(first).hasSize(7).isEqualTo(second);
        assertThat(java.util.Arrays.stream(first).allMatch(p -> p >= 0 && p < SIZE.bits())).isTrue();
        assertThat(SIZE.positions("bob")).isNotEqualTo(first);
    }

    @Test
    void anUnusableSizeIsRefused() {
        assertThatThrownBy(() -> new BloomConfig(10, 7)).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("bits");
        assertThatThrownBy(() -> new BloomConfig(1 << 20, 0)).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("hashes");
        assertThatThrownBy(() -> new BloomConfig(1 << 20, 65)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new BloomConfig(5_000_000_000L, 7)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new InMemoryBloomFilter(new BloomConfig(3_000_000_000L, 7)))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("Redis");
    }

    @Test
    void concurrentAddsLoseNothing() throws Exception {
        BloomFilter filter = new InMemoryBloomFilter(SIZE);
        ExecutorService pool = Executors.newFixedThreadPool(8);
        for (int t = 0; t < 8; t++) {
            final int thread = t;
            pool.submit(() -> {
                for (int i = 0; i < 5_000; i++) filter.add("t" + thread + "-u" + i);
            });
        }
        pool.shutdown();
        assertThat(pool.awaitTermination(30, TimeUnit.SECONDS)).isTrue();

        for (int t = 0; t < 8; t++) {
            for (int i = 0; i < 5_000; i++) assertThat(filter.mightContain("t" + t + "-u" + i)).isTrue();
        }
    }
}
