package dev.tsk.auth.core.mfa;

import dev.tsk.auth.core.model.Factor;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CodeChallengesTest {

    private static final byte[] KEY = "a-master-secret-of-enough-length".getBytes(StandardCharsets.UTF_8);

    private Instant now = Instant.parse("2026-12-19T10:00:00Z");
    private final Clock clock = new Clock() {
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    };
    private final MfaFakes.Factors factors = new MfaFakes.Factors();
    private final CodeChallenges codes = new CodeChallenges(factors, KEY, "email",
            new CodeChallenges.Settings(Duration.ofMinutes(10), 3, Duration.ofSeconds(60)), clock);
    private final List<String> delivered = new ArrayList<>();

    private Factor factor() {
        Factor f = new Factor();
        f.setId("F1");
        f.setUserId("u1");
        return f;
    }

    private Factor issued(String code, String binding) {
        Factor f = factor();
        assertThat(codes.issue(f, binding, true, () -> code, delivered::add)).isTrue();
        return f;
    }

    @Test
    void theCodeIsDeliveredButOnlyItsKeyedHashIsKept() {
        Factor f = issued("ab12 cd", "login:1");

        assertThat(delivered).containsExactly("ab12 cd");
        assertThat(f.getData()).doesNotContainValue("ab12 cd").doesNotContainValue("AB12CD");
        assertThat(f.data(CodeChallenges.HASH)).hasSize(64);
        assertThat(f.data(CodeChallenges.EXPIRES)).isEqualTo(now.plus(Duration.ofMinutes(10)).toString());
        assertThat(factors.findById("F1")).as("persisted").isPresent();
        assertThat(codes.expiry()).isEqualTo(Duration.ofMinutes(10));
    }

    @Test
    void theRightCodeForTheSameBindingWorksOnceWhateverItsSpacingOrCase() {
        Factor f = issued("AB12CD", "login:1");

        assertThat(codes.check(f, " ab12 cd ", "login:1")).isTrue();
        assertThat(codes.check(f, "AB12CD", "login:1")).as("single use").isFalse();
        assertThat(f.data(CodeChallenges.HASH)).isNull();
    }

    @Test
    void aCodeDoesNotOpenAnotherBindingFactorOrKind() {
        Factor f = issued("123456", "login:1");
        assertThat(codes.check(f, "123456", "login:2")).isFalse();

        Factor other = issued("123456", "login:1");
        other.setId("F2");
        assertThat(codes.check(other, "123456", "login:1")).isFalse();

        CodeChallenges sms = new CodeChallenges(factors, KEY, "sms",
                new CodeChallenges.Settings(Duration.ofMinutes(10), 3, Duration.ZERO), clock);
        assertThat(sms.check(issued("654321", "login:1"), "654321", "login:1")).isFalse();
    }

    @Test
    void wrongGuessesAreCountedAndTheLastAllowedOneBurnsTheCode() {
        Factor f = issued("123456", "login:1");

        assertThat(codes.check(f, "000000", "login:1")).isFalse();
        assertThat(f.data(CodeChallenges.ATTEMPTS)).isEqualTo("1");
        assertThat(codes.check(f, "000001", "login:1")).isFalse();
        assertThat(codes.check(f, "000002", "login:1")).isFalse();

        assertThat(f.data(CodeChallenges.HASH)).isNull();
        assertThat(codes.check(f, "123456", "login:1")).as("burned").isFalse();
    }

    @Test
    void anExpiredOrOverusedCodeIsBurnedOnTheNextTry() {
        Factor expired = issued("123456", "login:1");
        now = now.plus(Duration.ofMinutes(10));
        assertThat(codes.check(expired, "123456", "login:1")).isFalse();
        assertThat(expired.data(CodeChallenges.HASH)).isNull();

        Factor tooMany = issued("123456", "login:1");
        tooMany.data(CodeChallenges.ATTEMPTS, "3");
        assertThat(codes.check(tooMany, "123456", "login:1")).isFalse();
        assertThat(tooMany.data(CodeChallenges.HASH)).isNull();
    }

    @Test
    void nothingIsCheckedWithoutACodeOrWithBrokenData() {
        Factor f = issued("123456", "login:1");
        assertThat(codes.check(f, null, "login:1")).isFalse();
        assertThat(codes.check(f, "  ", "login:1")).isFalse();
        assertThat(codes.check(factor(), "123456", "login:1")).isFalse();

        f.data(CodeChallenges.ATTEMPTS, "many");
        assertThat(codes.check(f, "123456", "login:1")).as("unreadable attempts count as none").isTrue();

        Factor badDate = issued("123456", "login:1").data(CodeChallenges.EXPIRES, "soon");
        assertThat(codes.check(badDate, "123456", "login:1")).isFalse();
        assertThat(CodeChallenges.normalize(null)).isEmpty();
    }

    @Test
    void aResendForTheSameBindingWaitsForTheCooldown() {
        Factor f = issued("123456", "login:1");

        assertThat(codes.cooldownRemainingSeconds(f, "login:1")).hasValue(61);
        assertThat(codes.cooldownRemainingSeconds(f, "login:2")).isEmpty();
        now = now.plusSeconds(60);
        assertThat(codes.cooldownRemainingSeconds(f, "login:1")).isEmpty();
        assertThat(codes.cooldownRemainingSeconds(factor(), "login:1")).isEmpty();
    }

    @Test
    void aFailedDeliveryIsReportedAndCodesAreNotSavedUnlessAsked() {
        Factor f = factor();

        assertThat(codes.issue(f, "enrol", false, () -> "999999", c -> { throw new IllegalStateException("smtp down"); })).isFalse();
        assertThat(factors.findById("F1")).isEmpty();
    }

    @Test
    void codesNeedTheMasterSecret() {
        CodeChallenges.Settings s = new CodeChallenges.Settings(Duration.ofMinutes(1), 1, Duration.ZERO);
        assertThatThrownBy(() -> new CodeChallenges(factors, null, "email", s, clock)).hasMessageContaining("master secret");
        assertThatThrownBy(() -> new CodeChallenges(factors, new byte[0], "sms", s, clock)).hasMessageContaining("sms");
    }
}
