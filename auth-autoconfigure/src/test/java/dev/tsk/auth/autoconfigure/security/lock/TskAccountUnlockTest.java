package dev.tsk.auth.autoconfigure.security.lock;

import dev.tsk.auth.autoconfigure.properties.AccountLockSettings;
import dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter;
import dev.tsk.auth.core.lock.AccountLock;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.AuthNotificationPort.OtpChannel;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TskAccountUnlockTest {

    private final UserStore users = mock(UserStore.class);
    private final AccountLock lock = mock(AccountLock.class);
    private final AuthNotificationPort mail = mock(AuthNotificationPort.class);
    private final Map<String, AuthState> stored = new HashMap<>();
    private final AuthStateStore states = mock(AuthStateStore.class);
    private final AccountLockSettings settings = new AccountLockSettings();
    private TskAccountUnlock unlock;
    private String lastCode;

    @BeforeEach
    void setUp() {
        BaseUser alice = new BaseUser();
        alice.setId("u1");
        alice.setEmail("alice@x.com");
        when(users.findById("u1")).thenReturn(Optional.of(alice));
        when(users.findByEmail("alice@x.com")).thenReturn(Optional.of(alice));
        when(lock.isLocked("u1")).thenReturn(true);
        when(lock.unlock("u1")).thenReturn(true);
        doAnswer(inv -> stored.put(inv.getArgument(0), inv.getArgument(1))).when(states).put(anyString(), any(), any());
        when(states.get(anyString())).thenAnswer(inv -> Optional.ofNullable(stored.get(inv.<String>getArgument(0))));
        doAnswer(inv -> stored.remove(inv.<String>getArgument(0))).when(states).delete(anyString());
        doAnswer(inv -> lastCode = inv.getArgument(1)).when(mail).sendOtp(anyString(), anyString(), any());
        unlock = new TskAccountUnlock(users, lock, states, new InMemoryRateLimiter(), mail, settings);
    }

    @Test
    void theOwnerOfALockedAccountGetsASixDigitCodeAndItUnlocks() {
        unlock.sendCodeToUser("u1");

        verify(mail).sendOtp(eq("alice@x.com"), anyString(), eq(OtpChannel.EMAIL));
        assertThat(lastCode).matches("\\d{6}");
        assertThat(stored.get("account-unlock:u1").getMetadata()).doesNotContainValue(lastCode);

        assertThat(unlock.confirm(" Alice@X.com ", lastCode)).isTrue();
        verify(lock).unlock("u1");
        assertThat(stored).isEmpty();
    }

    @Test
    void aCodeWorksOnlyOnce() {
        unlock.sendCodeToUser("u1");
        String code = lastCode;
        unlock.confirm("alice@x.com", code);
        assertThat(unlock.confirm("alice@x.com", code)).isFalse();
    }

    @Test
    void fiveWrongCodesThrowTheCodeAway() {
        unlock.sendCodeToUser("u1");
        String code = lastCode;
        String wrong = code.equals("000000") ? "111111" : "000000";
        for (int i = 0; i < 4; i++) assertThat(unlock.confirm("alice@x.com", wrong)).isFalse();
        assertThat(stored).containsKey("account-unlock:u1");

        assertThat(unlock.confirm("alice@x.com", wrong)).isFalse();

        assertThat(stored).isEmpty();
        assertThat(unlock.confirm("alice@x.com", code)).isFalse();
        verify(lock, never()).unlock(anyString());
    }

    @Test
    void anExpiredCodeIsRefused() {
        unlock.sendCodeToUser("u1");
        stored.get("account-unlock:u1").setExpiresAt(Instant.now().minusSeconds(1));
        assertThat(unlock.confirm("alice@x.com", lastCode)).isFalse();
    }

    @Test
    void aWrongTryOnACodeAboutToExpireDropsIt() {
        unlock.sendCodeToUser("u1");
        AuthState state = stored.get("account-unlock:u1");
        state.setExpiresAt(Instant.now().plusMillis(1));
        // isExpired() may already be true by the time it is read; either way the code must not survive.
        unlock.confirm("alice@x.com", "999999".equals(lastCode) ? "888888" : "999999");
        try { Thread.sleep(5); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        assertThat(unlock.confirm("alice@x.com", lastCode)).isFalse();
    }

    @Test
    void askingForACodeSendsOnlyForALockedAccount() {
        unlock.sendCode("alice@x.com");
        verify(mail, times(1)).sendOtp(anyString(), anyString(), any());

        when(lock.isLocked("u1")).thenReturn(false);
        unlock.sendCode("alice@x.com");
        unlock.sendCode("nobody@x.com");
        unlock.sendCode(" ");
        unlock.sendCode(null);
        verify(mail, times(1)).sendOtp(anyString(), anyString(), any());
    }

    @Test
    void eachAddressMayAskFiveTimesPerWindow() {
        for (int i = 0; i < 7; i++) unlock.sendCode("alice@x.com");
        verify(mail, times(5)).sendOtp(anyString(), anyString(), any());
    }

    @Test
    void aNewCodeReplacesTheOldOne() {
        unlock.sendCodeToUser("u1");
        String first = lastCode;
        do { unlock.sendCodeToUser("u1"); } while (lastCode.equals(first));
        assertThat(unlock.confirm("alice@x.com", first)).isFalse();
        assertThat(unlock.confirm("alice@x.com", lastCode)).isTrue();
    }

    @Test
    void confirmingForAnUnknownAddressOrWithNothingFails() {
        assertThat(unlock.confirm("nobody@x.com", "123456")).isFalse();
        assertThat(unlock.confirm(null, "123456")).isFalse();
        assertThat(unlock.confirm("alice@x.com", null)).isFalse();
        assertThat(unlock.confirm("alice@x.com", "123456")).isFalse();   // no code was ever sent
    }

    @Test
    void withoutAMailSenderNothingIsSentAndNothingBreaks() {
        TskAccountUnlock noMail = new TskAccountUnlock(users, lock, states, new InMemoryRateLimiter(), null, settings);
        assertThatCode(() -> noMail.sendCodeToUser("u1")).doesNotThrowAnyException();
        assertThat(stored).isEmpty();
        noMail.sendCodeToUser(null);
        noMail.sendCodeToUser("nobody");
    }

    @Test
    void settingsShapeTheCode() {
        settings.setCodeTtl(Duration.ofMinutes(3));
        settings.setMaxCodeAttempts(1);
        unlock.sendCodeToUser("u1");
        ArgumentCaptor<Duration> ttl = ArgumentCaptor.forClass(Duration.class);
        verify(states).put(eq("account-unlock:u1"), any(), ttl.capture());
        assertThat(ttl.getValue()).isEqualTo(Duration.ofMinutes(3));

        unlock.confirm("alice@x.com", "999999".equals(lastCode) ? "888888" : "999999");
        assertThat(stored).isEmpty();
    }
}
