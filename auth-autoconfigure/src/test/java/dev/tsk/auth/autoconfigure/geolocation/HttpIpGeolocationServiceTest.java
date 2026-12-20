package dev.tsk.auth.autoconfigure.geolocation;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class HttpIpGeolocationServiceTest {

    private final HttpClient client = mock(HttpClient.class);
    private final HttpIpGeolocationService service =
            new HttpIpGeolocationService(new ObjectMapper(), Duration.ofMinutes(5), client);

    @Test
    @SuppressWarnings("unchecked")
    void anInterruptedLookupReturnsEmptyAndKeepsTheInterruptFlag() throws Exception {
        when(client.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenThrow(new InterruptedException("stop"));
        try {
            assertThat(service.lookup("8.8.8.8")).isEmpty();
            assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void privateAddressesNeverReachTheNetwork() throws Exception {
        assertThat(service.lookup("10.0.0.1")).isEmpty();
        assertThat(service.lookup(null)).isEmpty();
        verify(client, never()).send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class));
    }
}
