package dev.tsk.payments.web;

import dev.tsk.payments.spi.PaymentProviderException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.util.Map;
import java.util.NoSuchElementException;
import java.util.function.Supplier;

/** Maps the services' exceptions to {@code {"error": code}} answers, without leaking details. */
final class PaymentErrors {

    private static final Logger log = LoggerFactory.getLogger(PaymentErrors.class);

    private PaymentErrors() { }

    static ResponseEntity<?> run(Supplier<ResponseEntity<?>> call) {
        try {
            return call.get();
        } catch (NoSuchElementException e) {
            return error(HttpStatus.NOT_FOUND, e.getMessage());
        } catch (IllegalArgumentException e) {
            return error(HttpStatus.BAD_REQUEST, e.getMessage());
        } catch (PaymentProviderException e) {
            log.warn("[tsk-payments] gateway error: {}", e.getMessage());
            return error(HttpStatus.BAD_GATEWAY, "gateway_error");
        } catch (IllegalStateException e) {
            return error("payments_disabled".equals(e.getMessage()) ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.CONFLICT, e.getMessage());
        }
    }

    static ResponseEntity<?> error(HttpStatus status, String code) {
        return ResponseEntity.status(status).body(Map.of("error", code == null ? status.name().toLowerCase() : code));
    }

    static ResponseEntity<?> unauthorized() {
        return error(HttpStatus.UNAUTHORIZED, "unauthorized");
    }
}
