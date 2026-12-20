package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.ApiKey;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.EmailVerificationToken;
import dev.tsk.auth.core.model.OAuth2Client;
import dev.tsk.auth.core.model.UserCredential;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** What the default methods of the ports promise a custom store that does not override them. */
class PortDefaultsTest {

    private static final Instant NOW = Instant.parse("2026-12-19T10:00:00Z");

    @Test
    void aResetTokenIsTakenOnceAndOnlyBeforeItExpires() {
        UserCredential credential = new UserCredential("u1");
        AtomicReference<UserCredential> saved = new AtomicReference<>();
        CredentialStore store = Stub.of(CredentialStore.class)
                .on("findByResetTokenHash", a -> "hash".equals(a[0]) ? Optional.of(credential) : Optional.empty())
                .on("findByUserId", a -> "u1".equals(a[0]) ? Optional.of(credential) : Optional.empty())
                .on("save", a -> { saved.set((UserCredential) a[0]); return a[0]; })
                .build();

        assertThat(store.consumeResetToken("other", NOW)).as("unknown token").isFalse();

        credential.setResetTokenHash("hash");
        assertThat(store.consumeResetToken("hash", NOW)).as("no expiry").isFalse();
        credential.setResetTokenExpiresAt(NOW);
        assertThat(store.consumeResetToken("hash", NOW)).as("expires right now").isFalse();
        credential.setResetTokenExpiresAt(NOW.plusSeconds(60));
        credential.setResetTokenUsed(true);
        assertThat(store.consumeResetToken("hash", NOW)).as("already used").isFalse();
        assertThat(saved.get()).isNull();

        credential.setResetTokenUsed(false);
        assertThat(store.consumeResetToken("hash", NOW)).isTrue();
        assertThat(saved.get().getResetTokenHash()).isNull();
    }

    @Test
    @SuppressWarnings("deprecation")
    void theOldTotpStepOnlyMovesForward() {
        UserCredential credential = new UserCredential("u1");
        CredentialStore store = Stub.of(CredentialStore.class)
                .on("findByUserId", a -> "u1".equals(a[0]) ? Optional.of(credential) : Optional.empty())
                .on("save", a -> a[0])
                .build();
        assertThat(store.advanceLastUsedTotpStep("nobody", 5)).isFalse();
        assertThat(store.advanceLastUsedTotpStep("u1", 5)).isTrue();
        assertThat(store.advanceLastUsedTotpStep("u1", 5)).as("replay").isFalse();
        assertThat(store.advanceLastUsedTotpStep("u1", 4)).isFalse();
        assertThat(store.advanceLastUsedTotpStep("u1", 6)).isTrue();
        assertThat(credential.getLastUsedTotpStep()).isEqualTo(6);
    }

    @Test
    void aRotationIsRecordedOnlyOnALiveSession() {
        AuthSessionModel session = new AuthSessionModel();
        List<AuthSessionModel> saves = new ArrayList<>();
        SessionStore store = Stub.of(SessionStore.class)
                .on("findById", a -> "s1".equals(a[0]) ? Optional.of(session) : Optional.empty())
                .on("save", a -> { saves.add((AuthSessionModel) a[0]); return a[0]; })
                .build();

        assertThat(store.create(session)).as("create falls back to save").isSameAs(session);
        assertThat(store.recordRotation("gone", NOW, 1000, NOW)).isFalse();
        session.setRevoked(true);
        assertThat(store.recordRotation("s1", NOW, 1000, NOW)).isFalse();
        session.setRevoked(false);
        Instant expires = NOW.plus(Duration.ofDays(7));
        assertThat(store.recordRotation("s1", expires, 1000, NOW)).isTrue();
        assertThat(session.getExpiresAt()).isEqualTo(expires);
        assertThat(session.getRefreshTtlMs()).isEqualTo(1000);
        assertThat(session.getRotatedAt()).isEqualTo(NOW);
        assertThat(session.getLastActiveAt()).isEqualTo(NOW);
        assertThat(saves).hasSize(2);

        assertThat(store.supportsRefreshVersions()).isFalse();
        assertThat(store.wasRefreshVersionAdvancedSince("s1", 1, NOW)).isFalse();
        assertThatThrownBy(() -> store.advanceRefreshVersion("s1", 1))
                .isInstanceOf(UnsupportedOperationException.class).hasMessageContaining("reuse-detection");
    }

    @Test
    void auditStoresAppendOneByOneAndRefuseToPurgeUnlessTheyCan() {
        List<AuditEventStore.AuditEntry> recorded = new ArrayList<>();
        AuditEventStore store = Stub.of(AuditEventStore.class)
                .on("record", a -> { recorded.add((AuditEventStore.AuditEntry) a[0]); return null; })
                .build();
        AuditEventStore.AuditEntry ok = new AuditEventStore.AuditEntry("1", NOW, "LOGIN", "INFO", "u1", "password",
                "1.2.3.4", "curl", true, null);
        AuditEventStore.AuditEntry failed = new AuditEventStore.AuditEntry("2", NOW, "LOGIN", "WARN", "u1", "password",
                null, null, false, Map.of("reason", "bad"));
        store.recordAll(List.of(ok, failed));

        assertThat(recorded).containsExactly(ok, failed);
        assertThat(ok.outcome()).isEqualTo("SUCCESS");
        assertThat(ok.metadata()).isEmpty();
        assertThat(ok.changes()).isEmpty();
        assertThat(failed.outcome()).isEqualTo("FAILED");
        assertThat(failed.withId("9")).satisfies(e -> {
            assertThat(e.id()).isEqualTo("9");
            assertThat(e.metadata()).containsEntry("reason", "bad");
        });
        assertThat(store.oldestOccurredAt()).isEmpty();
        assertThatThrownBy(() -> store.purgeRange(NOW, NOW)).isInstanceOf(UnsupportedOperationException.class);

        AuditEventStore.AuditQuery q = new AuditEventStore.AuditQuery("LOGIN", "u1", NOW, NOW, 0, 20);
        assertThat(q.actorId()).isNull();
        assertThat(q.size()).isEqualTo(20);
    }

    @Test
    void createFallsBackToSaveForEveryStore() {
        BaseUser user = new BaseUser();
        ApiKey key = new ApiKey();
        OAuth2Client client = new OAuth2Client();
        EmailVerificationToken token = new EmailVerificationToken();
        assertThat(Stub.of(UserStore.class).on("save", a -> a[0]).build().create(user)).isSameAs(user);
        assertThat(Stub.of(ApiKeyStore.class).on("save", a -> a[0]).build().create(key)).isSameAs(key);
        assertThat(Stub.of(OAuth2ClientStore.class).on("save", a -> a[0]).build().create(client)).isSameAs(client);
        assertThat(Stub.of(EmailVerificationStore.class).on("save", a -> a[0]).build().create(token)).isSameAs(token);
    }

    @Test
    void emailShortcutsCallTheFullMethod() {
        List<String> sent = new ArrayList<>();
        AuthEmailNotificationPort port = Stub.of(AuthEmailNotificationPort.class)
                .on("sendEmailVerification", a -> { sent.add(a[0] + "|" + a[1] + "|" + a[2]); return null; })
                .build();
        port.sendEmailVerificationLink("a@b.c", "https://x/verify");
        port.sendEmailVerificationCode("a@b.c", "123456");
        port.sendEmailChangedNotice("a@b.c", "n*****@b.c", NOW, "1.2.3.4");
        assertThat(sent).containsExactly("a@b.c|https://x/verify|null", "a@b.c|null|123456");
        assertThat(AuthEmailNotificationPort.SecurityAlert.Kind.values()).contains(
                AuthEmailNotificationPort.SecurityAlert.Kind.ACCOUNT_LOCKED);
        assertThat(AuthNotificationPort.OtpChannel.valueOf("WHATSAPP")).isNotNull();
    }

    @Test
    void optionalAbilitiesHaveSafeDefaults() {
        RateLimiter limiter = Stub.of(RateLimiter.class).build();
        assertThat(limiter.peek("k", 1, Duration.ofMinutes(1)).allowed()).isTrue();
        limiter.reset("k");
        assertThat(RateLimiter.Decision.deny(Duration.ofSeconds(5)).retryAfter()).hasSeconds(5);

        assertThat(Stub.of(SubscriptionPort.class).build().maxApiKeys("u1")).isEmpty();
        assertThat(Stub.of(RefreshTokenReuseDetector.class).build().isRecentlySuperseded("s", 1)).isFalse();
        Stub.of(PlanCatalog.class).build().refresh();

        ProviderCatalog catalog = Stub.of(ProviderCatalog.class)
                .on("live", a -> List.of(new dev.tsk.auth.core.model.ExternalProvider("google", "Google", "oidc")))
                .build();
        assertThat(catalog.isLive("google")).isTrue();
        assertThat(catalog.isLive("github")).isFalse();

        assertThat(new IdentityStore.IdentityConflictException("google", "42"))
                .hasMessageContaining("google/42");
    }
}
