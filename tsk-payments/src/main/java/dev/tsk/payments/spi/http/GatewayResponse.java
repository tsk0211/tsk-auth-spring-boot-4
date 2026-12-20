package dev.tsk.payments.spi.http;

/** The gateway's answer: HTTP status and raw body. */
public record GatewayResponse(int status, String body) {

    public boolean ok() {
        return status >= 200 && status < 300;
    }
}
