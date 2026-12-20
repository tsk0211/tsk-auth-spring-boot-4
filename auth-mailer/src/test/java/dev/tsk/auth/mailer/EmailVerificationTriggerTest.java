package dev.tsk.auth.mailer;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.PostRegistrationHook;
import dev.tsk.auth.mailer.verification.EmailVerificationService;
import dev.tsk.auth.mailer.verification.EmailVerificationTrigger;
import dev.tsk.email.async.EmailAsyncExecutor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

class EmailVerificationTriggerTest {

    private final EmailAsyncExecutor executor = new EmailAsyncExecutor(1, 10);
    private final EmailVerificationService service = mock(EmailVerificationService.class);
    private final List<String> order = new ArrayList<>();

    @AfterEach
    void tearDown() {
        executor.close();
        if (TransactionSynchronizationManager.isSynchronizationActive()) TransactionSynchronizationManager.clearSynchronization();
    }

    private static BaseUser user() {
        return Fixtures.user("u1", "alice@example.com", "Alice", false);
    }

    @Test
    void theOriginalHookRunsFirstAndTheMailFollowsInTheBackground() throws Exception {
        PostRegistrationHook original = u -> order.add("hook");
        new EmailVerificationTrigger(original, () -> service, () -> executor).onRegistered(user());
        Fixtures.drain(executor);
        assertThat(order).containsExactly("hook");
        verify(service).issueForUser("u1", null, null);
    }

    @Test
    void whenTheOriginalHookFailsNothingIsQueuedAndTheFailureStillRollsRegistrationBack() throws Exception {
        PostRegistrationHook original = u -> { throw new IllegalStateException("role grant failed"); };
        assertThatThrownBy(() -> new EmailVerificationTrigger(original, () -> service, () -> executor).onRegistered(user()))
                .hasMessage("role grant failed");
        Fixtures.drain(executor);
        verifyNoInteractions(service);
    }

    @Test
    void insideATransactionTheMailWaitsForTheCommit() throws Exception {
        TransactionSynchronizationManager.initSynchronization();
        new EmailVerificationTrigger(u -> { }, () -> service, () -> executor).onRegistered(user());
        Fixtures.drain(executor);
        verify(service, never()).issueForUser(any(), any(), any());   // not yet: the user may still roll back

        for (TransactionSynchronization sync : TransactionSynchronizationManager.getSynchronizations()) sync.afterCommit();
        Fixtures.drain(executor);
        verify(service).issueForUser("u1", null, null);
    }

    @Test
    void aRolledBackRegistrationSendsNothing() throws Exception {
        TransactionSynchronizationManager.initSynchronization();
        new EmailVerificationTrigger(u -> { }, () -> service, () -> executor).onRegistered(user());
        for (TransactionSynchronization sync : TransactionSynchronizationManager.getSynchronizations()) {
            sync.afterCompletion(TransactionSynchronization.STATUS_ROLLED_BACK);
        }
        Fixtures.drain(executor);
        verify(service, never()).issueForUser(any(), any(), any());
    }

    @Test
    void aBrokenExecutorOrServiceNeverFailsTheRegistration() {
        org.junit.jupiter.api.Assertions.assertDoesNotThrow(() -> new EmailVerificationTrigger(u -> { }, () -> { throw new IllegalStateException("no service"); },
                () -> { throw new IllegalStateException("no executor"); })
                .onRegistered(user()));
    }
}
