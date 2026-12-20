package dev.tsk.auth.provider.webauthn;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.model.FactorStatus;
import dev.tsk.auth.core.provider.PasskeyLoginProvider.Challenge;
import dev.tsk.auth.provider.webauthn.WebAuthnMfaProviderTest.MutableClock;
import dev.tsk.auth.provider.webauthn.WebAuthnMfaProviderTest.Store;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Passkey sign-in end to end against the real Yubico verifier: a software authenticator registers a discoverable
 * credential and answers a usernameless request; the account comes only from what verified.
 */
class WebAuthnPasskeyLoginProviderTest {

    private static final String ORIGIN = "https://app.example.com";

    private Store store;
    private WebAuthnProperties props;
    private WebAuthnMfaProvider enrolment;
    private WebAuthnPasskeyLoginProvider passkeys;
    private int next;

    @BeforeEach
    void setUp() {
        store = new Store();
        MutableClock clock = new MutableClock(Instant.parse("2026-03-01T09:00:00Z"));
        props = new WebAuthnProperties();
        props.setEnabled(true);
        props.setRpId("example.com");
        props.setRpName("Example");
        props.setOrigins(Set.of(ORIGIN));
        props.getPasskeyLogin().setEnabled(true);
        enrolment = new WebAuthnMfaProvider(store, props, clock);
        passkeys = new WebAuthnPasskeyLoginProvider(store, props, clock);
    }

    private static BaseUser user(String id) {
        BaseUser u = new BaseUser();
        u.setId(id);
        u.setEmail(id.toLowerCase() + "@example.com");
        return u;
    }

    private static SoftwareAuthenticator passkey() {
        SoftwareAuthenticator key = new SoftwareAuthenticator(ORIGIN);
        key.userVerifying = true;
        key.discoverable = true;
        return key;
    }

    private String enroll(BaseUser user, SoftwareAuthenticator key) {
        Factor f = new Factor();
        f.setId("FA" + (++next));
        f.setUserId(user.getId());
        f.setType("WEBAUTHN");
        f.setStatus(FactorStatus.PENDING);
        Map<String, Object> setup = enrolment.beginEnrollment(user, f, Map.of());
        store.save(f);
        Factor loaded = store.get(f.getId());
        assertThat(enrolment.confirmEnrollment(user, loaded, key.create(setup))).isTrue();
        loaded.setStatus(FactorStatus.ACTIVE);
        store.save(loaded);
        return f.getId();
    }

    @Test
    void registrationAsksForADiscoverableCredentialAndUserVerification() {
        Factor f = new Factor();
        f.setId("FA1");
        Map<String, Object> setup = enrolment.beginEnrollment(user("US-1"), f, Map.of());

        @SuppressWarnings("unchecked") Map<String, Object> pk = (Map<String, Object>) setup.get("publicKey");
        @SuppressWarnings("unchecked") Map<String, Object> selection = (Map<String, Object>) pk.get("authenticatorSelection");
        assertThat(selection).containsEntry("residentKey", "required").containsEntry("userVerification", "required");
    }

    @Test
    void theRequestNamesNoAccountAndRequiresUserVerification() {
        Challenge challenge = passkeys.start();

        @SuppressWarnings("unchecked") Map<String, Object> pk = (Map<String, Object>) challenge.publicKey().get("publicKey");
        assertThat(pk.get("challenge")).asString().isNotBlank();
        assertThat(pk.get("allowCredentials")).satisfiesAnyOf(
                a -> assertThat(a).isNull(), a -> assertThat((List<?>) a).isEmpty());
        assertThat(pk).containsEntry("userVerification", "required").containsEntry("rpId", "example.com");
        assertThat(challenge.request()).isNotBlank();
    }

    @Test
    void aPasskeySignsInItsOwnAccount() {
        SoftwareAuthenticator alice = passkey();
        SoftwareAuthenticator bob = passkey();
        enroll(user("US-A"), alice);
        enroll(user("US-B"), bob);

        Challenge c1 = passkeys.start();
        assertThat(passkeys.finish(c1.request(), bob.get(c1.publicKey()))).contains("US-B");
        Challenge c2 = passkeys.start();
        assertThat(passkeys.finish(c2.request(), alice.get(c2.publicKey()))).contains("US-A");
    }

    @Test
    void theSignatureCounterIsAdvanced() {
        SoftwareAuthenticator key = passkey();
        String factorId = enroll(user("US-A"), key);

        Challenge c = passkeys.start();
        assertThat(passkeys.finish(c.request(), key.get(c.publicKey()))).isPresent();

        assertThat(store.get(factorId).getCounter()).isEqualTo(key.signatureCount);
        assertThat(store.get(factorId).getLastUsedAt()).isNotNull();
    }

    @Test
    void aReplayedAnswerFails() {
        SoftwareAuthenticator key = passkey();
        enroll(user("US-A"), key);
        Challenge c = passkeys.start();
        String answer = key.get(c.publicKey());

        assertThat(passkeys.finish(c.request(), answer)).isPresent();
        assertThat(passkeys.finish(c.request(), answer)).isEmpty();
    }

    @Test
    void anAnswerToAnotherRequestFails() {
        SoftwareAuthenticator key = passkey();
        enroll(user("US-A"), key);
        Challenge asked = passkeys.start();
        Challenge other = passkeys.start();

        assertThat(passkeys.finish(other.request(), key.get(asked.publicKey()))).isEmpty();
    }

    @Test
    void aForgedSignatureFails() {
        SoftwareAuthenticator key = passkey();
        enroll(user("US-A"), key);
        Challenge c = passkeys.start();

        assertThat(passkeys.finish(c.request(), SoftwareAuthenticator.tamper(key.get(c.publicKey())))).isEmpty();
    }

    @Test
    void anotherOriginFails() {
        SoftwareAuthenticator key = passkey();
        enroll(user("US-A"), key);
        key.originOverride = "https://app.example.com.evil.test";
        Challenge c = passkeys.start();

        assertThat(passkeys.finish(c.request(), key.get(c.publicKey()))).isEmpty();
    }

    @Test
    void anUnverifiedPersonFails() {
        SoftwareAuthenticator key = passkey();
        enroll(user("US-A"), key);
        key.userVerifying = false;
        Challenge c = passkeys.start();

        assertThat(passkeys.finish(c.request(), key.get(c.publicKey()))).isEmpty();
    }

    @Test
    void anAnswerWithoutAUserHandleFails() {
        SoftwareAuthenticator key = passkey();
        enroll(user("US-A"), key);
        key.discoverable = false;
        Challenge c = passkeys.start();

        assertThat(passkeys.finish(c.request(), key.get(c.publicKey()))).isEmpty();
    }

    @Test
    void anUnknownPasskeyFails() {
        SoftwareAuthenticator stranger = passkey();
        SoftwareAuthenticator known = passkey();
        enroll(user("US-A"), known);
        // The stranger claims Alice's user handle; its credential is not hers.
        stranger.userHandle = known.userHandle;
        Challenge c = passkeys.start();

        assertThat(passkeys.finish(c.request(), stranger.get(c.publicKey()))).isEmpty();
    }

    @Test
    void aRemovedOrPendingKeyCannotSignIn() {
        SoftwareAuthenticator key = passkey();
        String factorId = enroll(user("US-A"), key);
        Factor f = store.get(factorId);
        f.setStatus(FactorStatus.PENDING);
        store.save(f);
        Challenge c = passkeys.start();

        assertThat(passkeys.finish(c.request(), key.get(c.publicKey()))).isEmpty();
    }

    @Test
    void missingOrGarbageInputFails() {
        Challenge c = passkeys.start();
        assertThat(passkeys.finish(null, "{}")).isEmpty();
        assertThat(passkeys.finish(c.request(), null)).isEmpty();
        assertThat(passkeys.finish(c.request(), "  ")).isEmpty();
        assertThat(passkeys.finish(c.request(), "not json")).isEmpty();
        assertThat(passkeys.finish("not json", "{}")).isEmpty();
    }
}
