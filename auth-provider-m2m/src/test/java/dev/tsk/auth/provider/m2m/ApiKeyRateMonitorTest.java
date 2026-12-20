package dev.tsk.auth.provider.m2m;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.OptionalInt;

import static org.assertj.core.api.Assertions.assertThat;

class ApiKeyRateMonitorTest {

    private static final class MovableClock extends Clock {
        Instant now = Instant.parse("2026-01-01T00:00:10Z");
        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    private final MovableClock clock = new MovableClock();

    private ApiKeyRateMonitor monitor(int threshold) {
        return new ApiKeyRateMonitor(threshold, Duration.ofMinutes(10), clock);
    }

    @Test
    void exactlyTheThresholdIsFineTheNextCallAlertsOnce() {
        ApiKeyRateMonitor m = monitor(1000);
        for (int i = 1; i <= 1000; i++) assertThat(m.recordCall("k1")).isEmpty();

        assertThat(m.recordCall("k1")).isEqualTo(OptionalInt.of(1001));   // the 1001st call crosses it
        assertThat(m.recordCall("k1")).isEmpty();                         // and it does not repeat
        assertThat(m.recordCall("k1")).isEmpty();
    }

    @Test
    void aNewMinuteStartsFromZero() {
        ApiKeyRateMonitor m = monitor(5);
        for (int i = 0; i < 5; i++) m.recordCall("k1");
        clock.now = clock.now.plusSeconds(60);                            // next window
        for (int i = 0; i < 5; i++) assertThat(m.recordCall("k1")).isEmpty();
    }

    @Test
    void aSustainedFloodIsOneAlertPerCooldownNotOnePerMinute() {
        ApiKeyRateMonitor m = monitor(2);
        int alerts = 0;
        for (int minute = 0; minute < 10; minute++) {                     // 10 minutes of heavy traffic
            for (int i = 0; i < 5; i++) if (m.recordCall("k1").isPresent()) alerts++;
            clock.now = clock.now.plusSeconds(60);
        }
        assertThat(alerts).isEqualTo(1);

        clock.now = clock.now.plus(Duration.ofMinutes(10));               // cooldown over, still flooding
        int later = 0;
        for (int i = 0; i < 5; i++) if (m.recordCall("k1").isPresent()) later++;
        assertThat(later).isEqualTo(1);
    }

    @Test
    void keysAreCountedIndependently() {
        ApiKeyRateMonitor m = monitor(3);
        for (int i = 0; i < 3; i++) { m.recordCall("a"); m.recordCall("b"); }
        assertThat(m.recordCall("a")).isPresent();
        assertThat(m.recordCall("b")).isPresent();
        assertThat(m.recordCall("c")).isEmpty();
    }

    @Test
    void aThresholdOfZeroDisablesMonitoring() {
        ApiKeyRateMonitor m = monitor(0);
        for (int i = 0; i < 5000; i++) assertThat(m.recordCall("k1")).isEmpty();
    }

    @Test
    void aNullKeyIsIgnored() {
        assertThat(monitor(1).recordCall(null)).isEmpty();
    }
}
