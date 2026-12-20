package dev.tsk.auth.notifications.store;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.AuthNotification;
import dev.tsk.auth.notifications.entity.JpaAuthNotification;
import dev.tsk.auth.notifications.repository.JpaNotificationRepository;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.SimpleTransactionStatus;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class JpaNotificationStoreTest {

    private final JpaNotificationRepository repo = mock(JpaNotificationRepository.class);
    private final JpaNotificationStore store = new JpaNotificationStore(repo, new ObjectMapper());

    private static AuthNotification notification(String eventId) {
        AuthNotification n = new AuthNotification();
        n.setId("ntf_1");
        n.setEventId(eventId);
        n.setUserId("usr_1");
        n.setEventType("LOGIN");
        n.setMessage("hello");
        return n;
    }

    @Test
    void savesInItsOwnNewTransactionWhenATransactionManagerIsSet() {
        PlatformTransactionManager tm = mock(PlatformTransactionManager.class);
        SimpleTransactionStatus status = new SimpleTransactionStatus();
        when(tm.getTransaction(any())).thenReturn(status);
        store.setTransactionManager(tm);

        store.store(notification("evt-1"));

        ArgumentCaptor<TransactionDefinition> definition = ArgumentCaptor.forClass(TransactionDefinition.class);
        verify(tm).getTransaction(definition.capture());
        assertThat(definition.getValue().getPropagationBehavior())
                .isEqualTo(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        verify(repo).save(any(JpaAuthNotification.class));
        verify(tm).commit(status);
    }

    @Test
    void aConcurrentDuplicateInsertIsSwallowedAndRolledBack() {
        PlatformTransactionManager tm = mock(PlatformTransactionManager.class);
        SimpleTransactionStatus status = new SimpleTransactionStatus();
        when(tm.getTransaction(any())).thenReturn(status);
        when(repo.save(any(JpaAuthNotification.class))).thenThrow(new DataIntegrityViolationException("dup"));
        store.setTransactionManager(tm);

        assertDoesNotThrow(() -> store.store(notification("evt-2")));
        verify(tm).rollback(status);
    }

    @Test
    void savesDirectlyWithoutATransactionManager() {
        when(repo.save(any(JpaAuthNotification.class))).thenThrow(new DataIntegrityViolationException("dup"));
        assertDoesNotThrow(() -> store.store(notification(null)));
        verify(repo).save(any(JpaAuthNotification.class));
    }

    @Test
    void aKnownEventIdIsNotSavedAgain() {
        when(repo.existsByEventId("evt-3")).thenReturn(true);
        store.store(notification("evt-3"));
        verify(repo, never()).save(any(JpaAuthNotification.class));
    }
}
