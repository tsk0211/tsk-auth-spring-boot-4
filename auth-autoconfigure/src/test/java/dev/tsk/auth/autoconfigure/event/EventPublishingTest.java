package dev.tsk.auth.autoconfigure.event;

import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class EventPublishingTest {

    @AfterEach
    void clearTransaction() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) TransactionSynchronizationManager.clearSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(false);
    }

    private static AuthEvent event() {
        return AuthEvent.of(EventType.PASSWORD_CHANGED, "u1", "local", null, null, true);
    }

    @Test
    void withoutATransactionTheEventIsPublishedImmediately() {
        AuthEventPublisher publisher = mock(AuthEventPublisher.class);
        EventPublishing.afterCommit(publisher, event());
        verify(publisher).publish(any());
    }

    @Test
    void insideATransactionTheEventWaitsForTheCommit() {
        AuthEventPublisher publisher = mock(AuthEventPublisher.class);
        TransactionSynchronizationManager.initSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(true);

        EventPublishing.afterCommit(publisher, event());
        verify(publisher, never()).publish(any());                       // nothing yet — the change may still roll back

        for (TransactionSynchronization s : TransactionSynchronizationManager.getSynchronizations()) s.afterCommit();
        verify(publisher).publish(any());
    }

    @Test
    void aRolledBackTransactionNeverPublishes() {
        AuthEventPublisher publisher = mock(AuthEventPublisher.class);
        TransactionSynchronizationManager.initSynchronization();
        TransactionSynchronizationManager.setActualTransactionActive(true);

        EventPublishing.afterCommit(publisher, event());
        for (TransactionSynchronization s : TransactionSynchronizationManager.getSynchronizations()) {
            s.afterCompletion(TransactionSynchronization.STATUS_ROLLED_BACK);   // rollback: afterCommit is never called
        }
        verify(publisher, never()).publish(any());
    }

    @Test
    void aFailingPublisherNeverBreaksTheCaller() {
        AuthEventPublisher publisher = mock(AuthEventPublisher.class);
        doThrow(new IllegalStateException("kafka down")).when(publisher).publish(any());
        assertThatCode(() -> EventPublishing.afterCommit(publisher, event())).doesNotThrowAnyException();
    }

    @Test
    void aNullPublisherOrEventIsANoOp() {
        assertThatCode(() -> EventPublishing.afterCommit(null, event())).doesNotThrowAnyException();
        assertThatCode(() -> EventPublishing.afterCommit(mock(AuthEventPublisher.class), null)).doesNotThrowAnyException();
        assertThatCode(() -> EventPublishing.publish(null, null, new MockHttpServletRequest(), EventType.PIN_SET, "u", Map.of()))
                .doesNotThrowAnyException();
    }

    @Test
    void requestHelperFillsIpFromTheTrustedExtractorAndASanitizedUserAgent() {
        AuthEventPublisher publisher = mock(AuthEventPublisher.class);
        ClientIpExtractor ips = mock(ClientIpExtractor.class);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0");
        when(ips.extract(request)).thenReturn("203.0.113.9");

        EventPublishing.publish(publisher, ips, request, EventType.PIN_SET, "u1", Map.of("k", "v"));

        ArgumentCaptor<AuthEvent> c = ArgumentCaptor.forClass(AuthEvent.class);
        verify(publisher).publish(c.capture());
        assertThat(c.getValue().type()).isEqualTo(EventType.PIN_SET);
        assertThat(c.getValue().userId()).isEqualTo("u1");
        assertThat(c.getValue().ipAddress()).isEqualTo("203.0.113.9");
        assertThat(c.getValue().deviceInfo()).isNotBlank();
        assertThat(c.getValue().metadata()).containsEntry("k", "v");
    }

    @Test
    void withoutAnExtractorTheRemoteAddressIsUsed() {
        AuthEventPublisher publisher = mock(AuthEventPublisher.class);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("198.51.100.4");
        EventPublishing.publish(publisher, null, request, EventType.PIN_SET, "u1", Map.of());
        ArgumentCaptor<AuthEvent> c = ArgumentCaptor.forClass(AuthEvent.class);
        verify(publisher).publish(c.capture());
        assertThat(c.getValue().ipAddress()).isEqualTo("198.51.100.4");
    }
}
