package dev.tsk.payments.spi;

import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/** A webhook exactly as received: the raw body (signatures are over these bytes) and the headers, names in lower case. */
public record WebhookRequest(String body, Map<String, String> headers) {

    public WebhookRequest {
        body = body == null ? "" : body;
        headers = headers == null ? Map.of() : headers.entrySet().stream().filter(e -> e.getKey() != null && e.getValue() != null)
                .collect(Collectors.toUnmodifiableMap(e -> e.getKey().toLowerCase(Locale.ROOT), Map.Entry::getValue, (a, b) -> a));
    }

    public String header(String name) {
        return headers.get(name.toLowerCase(Locale.ROOT));
    }
}
