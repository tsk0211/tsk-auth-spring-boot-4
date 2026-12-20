package dev.tsk.auth.core.mfa;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.port.RateLimiter;
import dev.tsk.auth.core.provider.MfaProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Messages that cost something (an SMS, an email code) are capped per user: someone with a session or a password must not be
 * able to make the server send as many as they like. Providers that send nothing (an authenticator app) are never counted.
 */
class FactorServiceSendLimitTest {

    /** A provider that sends a message, counting what it "sent". */
    private static final class Texting implements MfaProvider {
        final AtomicInteger sent = new AtomicInteger();
        @Override public String mfaType() { return "SMS"; }
        @Override public boolean sendsMessages() { return true; }
        @Override public Map<String, Object> beginEnrollment(BaseUser u, Factor f, Map<String, String> r) { sent.incrementAndGet(); return Map.of("sent", true); }
        @Override public boolean confirmEnrollment(BaseUser u, Factor f, String p) { return true; }
        @Override public Map<String, Object> issueChallenge(BaseUser u, Factor f, String stateId) { sent.incrementAndGet(); return Map.of("sent", true); }
        @Override public boolean verify(BaseUser u, Factor f, String code, String stateId) { return true; }
    }

    /** At most {@code limit} calls per key, forever (the window never matters in these tests). */
    private static final class CountingLimiter implements RateLimiter {
        final Map<String, Integer> calls = new HashMap<>();
        @Override public Decision tryAcquire(String key, int limit, Duration window) {
            int n = calls.merge(key, 1, Integer::sum);
            return n <= limit ? Decision.allow() : Decision.deny(Duration.ofMinutes(42));
        }
    }

    private MfaFakes.Users users;
    private Texting sms;
    private MfaFakes.TestProvider totp;
    private FactorService service;
    private BaseUser alice;
    private BaseUser bob;
    private Factor aliceSms;

    @BeforeEach
    void setUp() {
        MfaFakes.Factors factors = new MfaFakes.Factors();
        users = new MfaFakes.Users();
        MfaFakes.Credentials credentials = new MfaFakes.Credentials();
        sms = new Texting();
        totp = new MfaFakes.TestProvider("TOTP");
        service = new FactorService(factors, users, credentials, new BackupCodes(credentials, new MfaFakes.Encryptor()), List.of(sms, totp));
        service.setSendLimit(new CountingLimiter(), 3, Duration.ofHours(1));
        alice = new BaseUser();
        alice.setId("u1");
        users.save(alice);
        bob = new BaseUser();
        bob.setId("u2");
        users.save(bob);
        aliceSms = new Factor();
        aliceSms.setId("FA1");
        aliceSms.setUserId("u1");
        aliceSms.setType("SMS");
    }

    @Test
    void afterTheCapNothingMoreIsSent_andTheAnswerSaysWhenToTryAgain() {
        for (int i = 0; i < 3; i++) assertThat(service.challenge(alice, aliceSms, "ls1")).containsEntry("sent", true);

        Map<String, Object> refused = service.challenge(alice, aliceSms, "ls1");

        assertThat(refused).containsEntry("sent", false).containsEntry("limited", true);
        assertThat((Long) refused.get("retryAfterSeconds")).isGreaterThan(0);
        assertThat(sms.sent.get()).isEqualTo(3);                         // the fourth never reached the provider
    }

    @Test
    void theCapIsPerUser() {
        for (int i = 0; i < 4; i++) service.challenge(alice, aliceSms, "ls1");

        Factor bobSms = new Factor();
        bobSms.setId("FA2");
        bobSms.setUserId("u2");
        bobSms.setType("SMS");
        assertThat(service.challenge(bob, bobSms, "ls2")).containsEntry("sent", true);
    }

    @Test
    void startingEnrolmentCountsAndIsRefusedPastTheCap() {
        for (int i = 0; i < 3; i++) service.begin("u1", "SMS", null, Map.of("phone", "+14155550123"));

        assertThatThrownBy(() -> service.begin("u1", "SMS", null, Map.of("phone", "+14155550123")))
                .isInstanceOfSatisfying(FactorException.class,
                        e -> assertThat(e.getReason()).isEqualTo(FactorException.Reason.TOO_MANY_REQUESTS));
        assertThat(sms.sent.get()).isEqualTo(3);
    }

    @Test
    void anAuthenticatorAppSendsNothingSoItIsNeverCounted() {
        Factor aliceTotp = new Factor();
        aliceTotp.setId("FA3");
        aliceTotp.setUserId("u1");
        aliceTotp.setType("TOTP");
        for (int i = 0; i < 50; i++) service.challenge(alice, aliceTotp, "ls1");

        // 50 app challenges used none of the SMS budget
        assertThat(service.challenge(alice, aliceSms, "ls1")).containsEntry("sent", true);
    }

    @Test
    void zeroSwitchesTheCapOff() {
        service.setSendLimit(new CountingLimiter(), 0, Duration.ofHours(1));
        for (int i = 0; i < 30; i++) assertThat(service.challenge(alice, aliceSms, "ls1")).containsEntry("sent", true);
    }
}
