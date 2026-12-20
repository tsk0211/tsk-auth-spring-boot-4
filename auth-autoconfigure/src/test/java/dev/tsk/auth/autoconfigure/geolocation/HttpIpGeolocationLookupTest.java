package dev.tsk.auth.autoconfigure.geolocation;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.GeoLocation;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** A public IP is looked up once and cached; every failure means "no location", never an error in the login. */
class HttpIpGeolocationLookupTest {

    private final HttpClient client = mock(HttpClient.class);

    @SuppressWarnings("unchecked")
    private void answer(int status, String body) throws Exception {
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(status);
        when(response.body()).thenReturn(body);
        when(client.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(response);
    }

    private HttpIpGeolocationService service(Duration ttl) {
        return new HttpIpGeolocationService(new ObjectMapper(), ttl, client);
    }

    @Test
    @SuppressWarnings("unchecked")
    void aLocationIsReadOnceAndServedFromTheCache() throws Exception {
        answer(200, "{\"ip\":\"8.8.8.8\",\"country_code\":\"US\",\"country_name\":\"United States\",\"region\":\"California\","
                + "\"city\":\"Mountain View\",\"timezone\":\"America/Los_Angeles\",\"org\":\"Google\",\"latitude\":37.4,\"longitude\":-122.1}");
        HttpIpGeolocationService service = service(Duration.ofMinutes(5));

        GeoLocation geo = service.lookup("8.8.8.8").orElseThrow();
        service.lookup("8.8.8.8");

        assertThat(geo.getCity()).isEqualTo("Mountain View");
        assertThat(geo.getCountryCode()).isEqualTo("US");
        assertThat(geo.getTimezone()).isEqualTo("America/Los_Angeles");
        assertThat(geo.getOrg()).isEqualTo("Google");
        assertThat(geo.getLatitude()).isEqualTo(37.4);
        assertThat(geo.getLongitude()).isEqualTo(-122.1);
        verify(client, times(1)).send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class));
    }

    @Test
    @SuppressWarnings("unchecked")
    void anExpiredEntryIsLookedUpAgain() throws Exception {
        answer(200, "{\"error\":true,\"reason\":\"Reserved IP\"}");
        HttpIpGeolocationService service = service(Duration.ZERO);
        assertThat(service.lookup("1.1.1.1")).as("an error answer is no location").isEmpty();
        Thread.sleep(2);
        service.lookup("1.1.1.1");
        verify(client, times(2)).send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class));
    }

    @Test
    void rateLimitsOtherStatusesBadJsonAndNetworkErrorsGiveNoLocation() throws Exception {
        answer(429, "");
        assertThat(service(Duration.ofMinutes(5)).lookup("8.8.4.4")).isEmpty();
        answer(500, "");
        assertThat(service(Duration.ofMinutes(5)).lookup("8.8.4.4")).isEmpty();
        answer(200, "not json");
        assertThat(service(Duration.ofMinutes(5)).lookup("8.8.4.4")).isEmpty();
        answer(200, "{\"latitude\":\"north\"}");
        assertThat(service(Duration.ofMinutes(5)).lookup("8.8.4.4")).hasValueSatisfying(g -> assertThat(g.getLatitude()).isNull());

        HttpClient failing = mock(HttpClient.class);
        when(failing.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenThrow(new IOException("reset"));
        assertThat(new HttpIpGeolocationService(new ObjectMapper(), Duration.ofMinutes(5), failing).lookup("8.8.4.4")).isEmpty();
        assertThat(new HttpIpGeolocationService(new ObjectMapper(), Duration.ofMinutes(5))).isNotNull();
    }

    @Test
    @SuppressWarnings("unchecked")
    void privateLoopbackAndLocalAddressesAreNeverSent() throws Exception {
        HttpIpGeolocationService service = service(Duration.ofMinutes(5));
        for (String ip : List.of("192.168.1.1", "172.16.0.1", "172.31.255.1", "127.0.0.1", "::1", "0:0:0:0:0:0:0:1",
                "fc00::1", "fd12::1", "localhost")) {
            assertThat(service.lookup(ip)).as(ip).isEmpty();
        }
        verify(client, times(0)).send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class));

        answer(200, "{\"city\":\"X\"}");
        service.lookup("172.32.0.1");
        service.lookup("172.x.0.1");
        verify(client, times(2)).send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class));
    }
}
