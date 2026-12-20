package dev.tsk.auth.core.mfa;

import dev.tsk.auth.core.mfa.FactorException.Reason;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.model.FactorStatus;
import dev.tsk.auth.core.model.UserCredential;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FactorServiceTest {

    private MfaFakes.Factors factors;
    private MfaFakes.Users users;
    private MfaFakes.Credentials credentials;
    private BackupCodes backupCodes;
    private MfaFakes.TestProvider totp;
    private MfaFakes.TestProvider email;
    private MutableClock clock;
    private FactorService service;
    private BaseUser alice;

    @BeforeEach
    void setUp() {
        factors = new MfaFakes.Factors();
        users = new MfaFakes.Users();
        credentials = new MfaFakes.Credentials();
        backupCodes = new BackupCodes(credentials, new MfaFakes.Encryptor());
        totp = new MfaFakes.TestProvider("TOTP");
        email = new MfaFakes.TestProvider("EMAIL");
        clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        service = new FactorService(factors, users, credentials, backupCodes, List.of(totp, email), clock);
        alice = new BaseUser();
        alice.setId("u1");
        users.save(alice);
    }

    private Factor enrolled(String type) {
        Factor f = service.begin("u1", type, null, Map.of()).factor();
        service.confirm("u1", f.getId(), "good");
        return factors.byId.get(f.getId());
    }

    // ── enrolment ──────────────────────────────────────────────────────────────

    @Test
    void beginCreatesAPendingFactorWithAGeneratedIdAndProviderData() {
        FactorService.Started started = service.begin("u1", "totp", "  Phone ", Map.of());

        Factor f = started.factor();
        assertThat(f.getId()).startsWith("FA");
        assertThat(f.getStatus()).isEqualTo(FactorStatus.PENDING);
        assertThat(f.getType()).isEqualTo("TOTP");
        assertThat(f.getLabel()).isEqualTo("Phone");
        assertThat(f.data("seed")).isEqualTo("seed-for-" + f.getId());
        assertThat(started.setup()).containsEntry("seed", "shown-once");
        assertThat(factors.byId).containsKey(f.getId());
        assertThat(users.byId.get("u1").isMfaEnabled()).as("not enabled until confirmed").isFalse();
    }

    @Test
    void anUnsupportedTypeIsRejected() {
        assertThatThrownBy(() -> service.begin("u1", "CARRIER_PIGEON", null, Map.of()))
                .isInstanceOfSatisfying(FactorException.class, e -> assertThat(e.getReason()).isEqualTo(Reason.UNSUPPORTED_TYPE));
        assertThatThrownBy(() -> service.begin("u1", null, null, Map.of())).isInstanceOf(FactorException.class);
    }

    @Test
    void restartingASetupReplacesTheHalfFinishedOneOfThatType() {
        Factor first = service.begin("u1", "TOTP", null, Map.of()).factor();
        Factor second = service.begin("u1", "TOTP", null, Map.of()).factor();
        Factor otherType = service.begin("u1", "EMAIL", null, Map.of()).factor();

        assertThat(factors.byId).doesNotContainKey(first.getId()).containsKeys(second.getId(), otherType.getId());
    }

    @Test
    void confirmingTheFirstFactorActivatesItSetsTheUserFlagsAndReturnsTheBackupCodes() {
        Factor pending = service.begin("u1", "TOTP", null, Map.of()).factor();

        FactorService.Confirmed done = service.confirm("u1", pending.getId(), "good");

        assertThat(done.factor().getStatus()).isEqualTo(FactorStatus.ACTIVE);
        assertThat(factors.byId.get(pending.getId()).getStatus()).isEqualTo(FactorStatus.ACTIVE);
        assertThat(done.backupCodes()).hasSize(10);
        assertThat(backupCodes.remaining("u1")).containsExactlyElementsOf(done.backupCodes());
        assertThat(users.byId.get("u1").isMfaEnabled()).isTrue();
        assertThat(users.byId.get("u1").getMfaType()).isEqualTo("TOTP");
    }

    @Test
    void aSecondFactorSharesTheExistingBackupCodesAndDoesNotReturnNewOnes() {
        enrolled("TOTP");
        List<String> before = backupCodes.remaining("u1");

        Factor pending = service.begin("u1", "EMAIL", null, Map.of()).factor();
        FactorService.Confirmed done = service.confirm("u1", pending.getId(), "good");

        assertThat(done.backupCodes()).isNull();
        assertThat(backupCodes.remaining("u1")).containsExactlyElementsOf(before);
        assertThat(users.byId.get("u1").getMfaType()).as("the user's default type stays TOTP").isEqualTo("TOTP");
    }

    @Test
    void aWrongProofLeavesTheFactorPending() {
        Factor pending = service.begin("u1", "TOTP", null, Map.of()).factor();

        assertThatThrownBy(() -> service.confirm("u1", pending.getId(), "nope"))
                .isInstanceOfSatisfying(FactorException.class, e -> assertThat(e.getReason()).isEqualTo(Reason.INVALID_PROOF));
        assertThatThrownBy(() -> service.confirm("u1", pending.getId(), null)).isInstanceOf(FactorException.class);

        assertThat(factors.byId.get(pending.getId()).getStatus()).isEqualTo(FactorStatus.PENDING);
        assertThat(users.byId.get("u1").isMfaEnabled()).isFalse();
        assertThat(backupCodes.exists("u1")).isFalse();
    }

    @Test
    void aStalePendingFactorExpiresAndIsDeleted() {
        Factor pending = service.begin("u1", "TOTP", null, Map.of()).factor();
        clock.advance(FactorService.PENDING_TTL.plusSeconds(1));

        assertThatThrownBy(() -> service.confirm("u1", pending.getId(), "good"))
                .isInstanceOfSatisfying(FactorException.class, e -> assertThat(e.getReason()).isEqualTo(Reason.EXPIRED));
        assertThat(factors.byId).doesNotContainKey(pending.getId());
    }

    @Test
    void confirmingAnActiveFactorOrSomeoneElsesFactorFails() {
        Factor active = enrolled("TOTP");
        assertThatThrownBy(() -> service.confirm("u1", active.getId(), "good"))
                .isInstanceOfSatisfying(FactorException.class, e -> assertThat(e.getReason()).isEqualTo(Reason.INVALID_STATE));

        BaseUser bob = new BaseUser();
        bob.setId("u2");
        users.save(bob);
        assertThatThrownBy(() -> service.confirm("u2", active.getId(), "good"))
                .isInstanceOfSatisfying(FactorException.class, e -> assertThat(e.getReason()).isEqualTo(Reason.NOT_FOUND));
    }

    // ── removal ────────────────────────────────────────────────────────────────

    @Test
    void removingTheLastActiveFactorClearsTheFlagsAndTheBackupCodes() {
        Factor only = enrolled("TOTP");

        service.remove("u1", only.getId());

        assertThat(factors.byId).isEmpty();
        assertThat(users.byId.get("u1").isMfaEnabled()).isFalse();
        assertThat(users.byId.get("u1").getMfaType()).isNull();
        assertThat(backupCodes.exists("u1")).isFalse();
    }

    @Test
    void removingOneOfTwoKeepsMfaOnAndTheCodes() {
        Factor first = enrolled("TOTP");
        Factor second = enrolled("EMAIL");

        service.remove("u1", first.getId());

        assertThat(users.byId.get("u1").isMfaEnabled()).isTrue();
        assertThat(users.byId.get("u1").getMfaType()).isEqualTo("EMAIL");
        assertThat(backupCodes.exists("u1")).isTrue();
        assertThat(factors.byId).containsOnlyKeys(second.getId());
    }

    @Test
    void removingAnUnknownFactorFails() {
        assertThatThrownBy(() -> service.remove("u1", "FAnope"))
                .isInstanceOfSatisfying(FactorException.class, e -> assertThat(e.getReason()).isEqualTo(Reason.NOT_FOUND));
    }

    // ── login ──────────────────────────────────────────────────────────────────

    @Test
    void verifyFindsTheRightFactorByIdTypeOrAny() {
        Factor t = enrolled("TOTP");
        Factor e = enrolled("EMAIL");

        assertThat(service.verify(alice, null, null, "ok-" + t.getId(), "s")).isTrue();
        assertThat(service.verify(alice, null, null, "ok-" + e.getId(), "s")).isTrue();
        assertThat(service.verify(alice, "EMAIL", null, "ok-" + e.getId(), "s")).isTrue();
        assertThat(service.verify(alice, "EMAIL", null, "ok-" + t.getId(), "s")).as("wrong type").isFalse();
        assertThat(service.verify(alice, null, e.getId(), "ok-" + t.getId(), "s")).as("wrong factor").isFalse();
        assertThat(service.verify(alice, null, null, "wrong", "s")).isFalse();
        assertThat(service.verify(alice, null, null, "", "s")).isFalse();
    }

    @Test
    void aPendingFactorIsNeverUsedAtLogin() {
        enrolled("TOTP");
        Factor pending = service.begin("u1", "EMAIL", null, Map.of()).factor();

        assertThat(service.verify(alice, null, null, "ok-" + pending.getId(), "s")).isFalse();
        assertThat(service.activeFactors("u1")).extracting(Factor::getType).containsExactly("TOTP");
    }

    @Test
    void aBackupCodeWorksOnceForAnyFactorAndFailsAfterwards() {
        Factor t = enrolled("TOTP");
        String code = backupCodes.remaining("u1").get(0);

        assertThat(service.verify(alice, "TOTP", t.getId(), code, "s")).isTrue();
        assertThat(service.verify(alice, "TOTP", t.getId(), code, "s")).isFalse();
        assertThat(service.verifyAny(alice, "ok-" + t.getId())).isTrue();
    }

    @Test
    void theDefaultFactorPrefersOnesThatSendNothing() {
        Factor e = enrolled("EMAIL");
        Factor t = enrolled("TOTP");

        assertThat(service.defaultFactor(service.activeFactors("u1"))).get().extracting(Factor::getId).isEqualTo(t.getId());
        assertThat(service.defaultFactor(List.of(e))).get().extracting(Factor::getId).isEqualTo(e.getId());
        assertThat(service.defaultFactor(List.of())).isEmpty();
    }

    @Test
    void challengeGoesToTheFactorsOwnProvider() {
        Factor e = enrolled("EMAIL");

        assertThat(service.challenge(alice, e, "state")).containsEntry("sent", true);
        assertThat(email.challenged).containsExactly(e.getId());
        assertThat(totp.challenged).isEmpty();
    }

    // ── legacy TOTP ────────────────────────────────────────────────────────────

    @Test
    void aTotpSecretFromBeforeFactorsBecomesAnActiveFactorOnce() {
        UserCredential cred = new UserCredential("u1");
        cred.setTotpSecret("enc(LEGACY)");
        cred.setLastUsedTotpStep(42L);
        cred.setBackupCodesEncrypted("enc(AAAAA-11111)");
        credentials.save(cred);
        alice.setMfaEnabled(true);
        alice.setMfaType("TOTP");

        List<Factor> first = service.list("u1");
        List<Factor> second = service.list("u1");

        assertThat(first).hasSize(1);
        assertThat(second).hasSize(1);
        Factor migrated = first.get(0);
        assertThat(migrated.getId()).startsWith("FA");
        assertThat(migrated.getType()).isEqualTo("TOTP");
        assertThat(migrated.isActive()).isTrue();
        assertThat(migrated.data("secret")).isEqualTo("enc(LEGACY)");
        assertThat(migrated.getCounter()).isEqualTo(42L);
        assertThat(credentials.byUser.get("u1").getTotpSecret()).isNull();
        assertThat(credentials.byUser.get("u1").getLastUsedTotpStep()).isNull();
        assertThat(credentials.byUser.get("u1").getBackupCodesEncrypted()).as("backup codes stay").isNotNull();
        assertThat(users.byId.get("u1").isMfaEnabled()).isTrue();
    }

    // ── helpers ────────────────────────────────────────────────────────────────

    private static final class MutableClock extends Clock {
        private Instant now;
        MutableClock(Instant start) { this.now = start; }
        void advance(Duration d) { now = now.plus(d); }
        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }
}
