package dev.tsk.auth.core.notify;

import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.GeoLocation;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.IpGeolocationService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class NewDeviceAlertsTest {

    private static final String WIN_CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36";
    private static final String WIN_CHROME_NEWER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36";
    private static final String IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1";
    private static final String ANDROID = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36";

    private final AuthEventPublisher publisher = mock(AuthEventPublisher.class);
    private final Executor direct = Runnable::run;

    private static AuthSessionModel session(String ua, boolean revoked) {
        AuthSessionModel s = new AuthSessionModel();
        s.setDeviceInfo(ua);
        s.setRevoked(revoked);
        return s;
    }

    private static GeoLocation pune() {
        GeoLocation g = new GeoLocation();
        g.setCity("Pune");
        g.setRegion("Maharashtra");
        g.setCountryName("India");
        return g;
    }

    private AuthEvent captured() {
        ArgumentCaptor<AuthEvent> c = ArgumentCaptor.forClass(AuthEvent.class);
        verify(publisher).publish(c.capture());
        return c.getValue();
    }

    // ── what counts as new ────────────────────────────────────────────────────

    @Test
    void theVeryFirstLoginIsNeverAlerted() {
        new NewDeviceAlerts(publisher, null, direct).onLogin("u1", "local", "1.1.1.1", WIN_CHROME, List.of());
        verify(publisher, never()).publish(any());
    }

    @Test
    void aKnownOsAndBrowserIsNotNewEvenAtADifferentBrowserVersion() {
        new NewDeviceAlerts(publisher, null, direct).onLogin("u1", "local", "1.1.1.1", WIN_CHROME_NEWER,
                List.of(session(WIN_CHROME, false)));
        verify(publisher, never()).publish(any());
    }

    @Test
    void aDifferentOsOrBrowserIsNew() {
        new NewDeviceAlerts(publisher, null, direct).onLogin("u1", "local", "1.1.1.1", IPHONE,
                List.of(session(WIN_CHROME, false)));
        AuthEvent e = captured();
        assertThat(e.type()).isEqualTo(EventType.NEW_DEVICE_LOGIN);
        assertThat(e.userId()).isEqualTo("u1");
        assertThat(e.metadata().get("device")).containsIgnoringCase("iPhone");
    }

    @Test
    void revokedAndExpiredSessionsStillCountAsKnownDevices() {
        // logging out everywhere must not make the user's own laptop "new" on the next login
        new NewDeviceAlerts(publisher, null, direct).onLogin("u1", "local", "1.1.1.1", WIN_CHROME,
                List.of(session(WIN_CHROME, true)));
        verify(publisher, never()).publish(any());
    }

    @Test
    void anyOneMatchingSessionIsEnough() {
        new NewDeviceAlerts(publisher, null, direct).onLogin("u1", "local", "1.1.1.1", ANDROID,
                List.of(session(WIN_CHROME, false), session(IPHONE, false), session(ANDROID, true)));
        verify(publisher, never()).publish(any());
    }

    @Test
    void missingUserAgentsCompareAsOneUnknownDevice() {
        assertThat(NewDeviceAlerts.isNewDevice(List.of(session(null, false)), null)).isFalse();
        assertThat(NewDeviceAlerts.isNewDevice(List.of(session(null, false)), WIN_CHROME)).isTrue();
    }

    @Test
    void anUnreadableHistoryMeansNoAlertRatherThanAFalseOne() {
        new NewDeviceAlerts(publisher, null, direct).onLogin("u1", "local", "1.1.1.1", WIN_CHROME, null);
        verify(publisher, never()).publish(any());
    }

    // ── location ──────────────────────────────────────────────────────────────

    @Test
    void theAlertCarriesTheLocationWhenTheLookupSucceeds() {
        IpGeolocationService geo = mock(IpGeolocationService.class);
        when(geo.lookup("203.0.113.9")).thenReturn(Optional.of(pune()));
        new NewDeviceAlerts(publisher, geo, direct).onLogin("u1", "local", "203.0.113.9", IPHONE,
                List.of(session(WIN_CHROME, false)));
        AuthEvent e = captured();
        assertThat(e.metadata()).containsEntry("city", "Pune").containsEntry("country", "India")
                .containsEntry("location", "Pune, Maharashtra, India");
        assertThat(e.ipAddress()).isEqualTo("203.0.113.9");
    }

    @Test
    void aCityThatRepeatsTheRegionIsNotWrittenTwice() {
        GeoLocation g = new GeoLocation();
        g.setCity("Singapore");
        g.setRegion("Singapore");
        g.setCountryName("Singapore");
        IpGeolocationService geo = mock(IpGeolocationService.class);
        when(geo.lookup("1.2.3.4")).thenReturn(Optional.of(g));
        new NewDeviceAlerts(publisher, geo, direct).onLogin("u1", "local", "1.2.3.4", IPHONE, List.of(session(WIN_CHROME, false)));
        assertThat(captured().metadata()).containsEntry("location", "Singapore");
    }

    @Test
    void aFailedOrEmptyLookupStillSendsTheAlertWithoutALocation() {
        IpGeolocationService boom = mock(IpGeolocationService.class);
        when(boom.lookup(any())).thenThrow(new IllegalStateException("geo api down"));
        new NewDeviceAlerts(publisher, boom, direct).onLogin("u1", "local", "1.1.1.1", IPHONE, List.of(session(WIN_CHROME, false)));
        assertThat(captured().metadata()).doesNotContainKey("location").containsKey("device");
    }

    @Test
    void aFullLookupPoolStillSendsTheAlertImmediately() {
        IpGeolocationService geo = mock(IpGeolocationService.class);
        Executor full = r -> { throw new RejectedExecutionException("queue full"); };
        new NewDeviceAlerts(publisher, geo, full).onLogin("u1", "local", "1.1.1.1", IPHONE, List.of(session(WIN_CHROME, false)));
        assertThat(captured().type()).isEqualTo(EventType.NEW_DEVICE_LOGIN);
        verify(geo, never()).lookup(any());
    }

    @Test
    void noIpMeansNoLookupAndAStillSentAlert() {
        IpGeolocationService geo = mock(IpGeolocationService.class);
        new NewDeviceAlerts(publisher, geo, direct).onLogin("u1", "local", null, IPHONE, List.of(session(WIN_CHROME, false)));
        verify(geo, never()).lookup(any());
        assertThat(captured().type()).isEqualTo(EventType.NEW_DEVICE_LOGIN);
    }

    // ── never breaks a login ──────────────────────────────────────────────────

    @Test
    void aFailingPublisherNeverEscapes() {
        doThrow(new IllegalStateException("bus down")).when(publisher).publish(any());
        org.junit.jupiter.api.Assertions.assertDoesNotThrow(() -> new NewDeviceAlerts(publisher, null, direct)
                .onLogin("u1", "local", "1.1.1.1", IPHONE, List.of(session(WIN_CHROME, false))));
    }

    @Test
    void nullPublisherOrUserIsANoOp() {
        new NewDeviceAlerts(null, null, direct).onLogin("u1", "local", "1.1.1.1", IPHONE, List.of(session(WIN_CHROME, false)));
        new NewDeviceAlerts(publisher, null, direct).onLogin(null, "local", "1.1.1.1", IPHONE, List.of(session(WIN_CHROME, false)));
        verify(publisher, never()).publish(any());
    }

    @Test
    void newDeviceLoginIsRatedMedium() {
        assertThat(new EventSeverityPolicy().severityOf(EventType.NEW_DEVICE_LOGIN))
                .isEqualTo(dev.tsk.auth.core.model.EventSeverity.MEDIUM);
    }
}
