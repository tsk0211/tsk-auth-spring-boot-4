package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/** A reset link works once, can be checked without being spent, and a request that loses a race changes nothing. */
class RecoveryTokenSingleUseTest {

    private static final String TOKEN = "raw-reset-token";

    /** Credential store kept in a map; {@code loseNextConsume} simulates a concurrent request taking the token first. */
    static class MapCredentialStore implements CredentialStore {
        final Map<String, UserCredential> rows = new ConcurrentHashMap<>();
        boolean loseNextConsume;

        @Override public Optional<UserCredential> findByUserId(String userId) { return Optional.ofNullable(copy(rows.get(userId))); }
        @Override public Optional<UserCredential> findByResetTokenHash(String hash) {
            return rows.values().stream().filter(c -> hash.equals(c.getResetTokenHash())).findFirst().map(MapCredentialStore::copy);
        }
        @Override public UserCredential save(UserCredential c) { rows.put(c.getUserId(), copy(c)); return c; }
        @Override public void deleteByUserId(String userId) { rows.remove(userId); }
        @Override public boolean consumeResetToken(String hash, Instant now) {
            if (loseNextConsume) { loseNextConsume = false; return false; }
            return CredentialStore.super.consumeResetToken(hash, now);
        }

        static UserCredential copy(UserCredential c) {
            if (c == null) return null;
            UserCredential d = new UserCredential(c.getUserId());
            d.setPasswordHash(c.getPasswordHash());
            d.setResetTokenHash(c.getResetTokenHash());
            d.setResetTokenExpiresAt(c.getResetTokenExpiresAt());
            d.setResetTokenUsed(c.isResetTokenUsed());
            return d;
        }
    }

    private MapCredentialStore credentials;
    private SessionStore sessions;
    private TskRecoveriesController controller;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() throws Exception {
        credentials = new MapCredentialStore();
        sessions = mock(SessionStore.class);
        controller = new TskRecoveriesController(mock(UserStore.class), credentials, sessions, mock(AttemptTracker.class),
                mock(AuthEventPublisher.class), mock(ObjectProvider.class), "https://app.example.com", 15);
        issue(Instant.now().plusSeconds(600));
    }

    private void issue(Instant expiresAt) throws Exception {
        issue(TOKEN, expiresAt);
    }

    private void issue(String token, Instant expiresAt) throws Exception {
        UserCredential c = new UserCredential("u1");
        c.setPasswordHash("old-hash");
        c.setResetTokenHash(HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8))));
        c.setResetTokenExpiresAt(expiresAt);
        credentials.save(c);
    }

    private static RecoveriesApi.ConfirmRecoveryRequest confirm() {
        return new RecoveriesApi.ConfirmRecoveryRequest(TOKEN, "brand-new-pass-9");
    }

    private static RecoveriesApi.ValidateRecoveryRequest check(String token) {
        return new RecoveriesApi.ValidateRecoveryRequest(token);
    }

    @Test
    void checkingALink_doesNotSpendIt() {
        assertThat(controller.validate(check(TOKEN)).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(controller.validate(check(TOKEN)).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(controller.confirm(confirm()).getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void checkingAnUnknownOrExpiredLink_answersLikeConfirmWould() throws Exception {
        assertThat(controller.validate(check("not-a-token")).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        issue(Instant.now().minusSeconds(1));
        assertThat(controller.validate(check(TOKEN)).getStatusCode()).isEqualTo(HttpStatus.GONE);
    }

    @Test
    void aLinkWorksOnce() {
        assertThat(controller.confirm(confirm()).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(credentials.rows.get("u1").getPasswordHash()).isNotEqualTo("old-hash");

        assertThat(controller.confirm(confirm()).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(controller.validate(check(TOKEN)).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        verify(sessions, times(1)).revokeAllByUserId("u1");
    }

    @Test
    void theRequestThatLosesTheRace_changesNothing() {
        credentials.loseNextConsume = true;

        assertThat(controller.confirm(confirm()).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);

        assertThat(credentials.rows.get("u1").getPasswordHash()).isEqualTo("old-hash");
        verify(sessions, never()).revokeAllByUserId(anyString());
    }

    @Test
    void aNewerLinkMakesTheOlderOneStopWorking() throws Exception {
        issue("newer-reset-token", Instant.now().plusSeconds(600));

        assertThat(controller.confirm(confirm()).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(credentials.rows.get("u1").getPasswordHash()).isEqualTo("old-hash");
        assertThat(controller.confirm(new RecoveriesApi.ConfirmRecoveryRequest("newer-reset-token", "brand-new-pass-9"))
                .getStatusCode()).isEqualTo(HttpStatus.OK);
    }
}
