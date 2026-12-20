package dev.tsk.payments.web;

import dev.tsk.payments.process.PaymentWebhookHandler;
import dev.tsk.payments.spi.WebhookRequest;
import dev.tsk.payments.verify.WebhookRejectedException;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.util.Map;

/**
 * Default {@link PaymentWebhookApi}. Reads the raw body (signatures are over the exact bytes) up to
 * {@code tsk.payments.webhook.max-body-size}, then hands it to the {@link PaymentWebhookHandler}. Answers never echo the
 * body or any detail of the payment.
 */
@RestController
public class TskPaymentWebhookController implements PaymentWebhookApi {

    private static final Logger log = LoggerFactory.getLogger(TskPaymentWebhookController.class);

    private final PaymentWebhookHandler handler;
    private final int maxBodySize;

    public TskPaymentWebhookController(PaymentWebhookHandler handler, int maxBodySize) {
        this.handler = handler;
        this.maxBodySize = Math.max(1024, maxBodySize);
    }

    @Override
    public ResponseEntity<?> receive(String provider, HttpServletRequest request) {
        String body;
        try {
            body = WebhookBodies.read(request, maxBodySize);
        } catch (IOException e) {
            return PaymentErrors.error(HttpStatus.BAD_REQUEST, "unreadable_body");
        }
        if (body == null) return PaymentErrors.error(HttpStatus.PAYLOAD_TOO_LARGE, "body_too_large");
        try {
            return ResponseEntity.ok(Map.of("status", handler.handle(provider, new WebhookRequest(body, WebhookBodies.headers(request)))));
        } catch (WebhookRejectedException e) {
            return PaymentErrors.error(HttpStatus.valueOf(e.status()), e.code());
        } catch (RuntimeException e) {
            log.error("[tsk-payments] {} webhook failed; the gateway will retry: {}", provider, e.toString());
            return PaymentErrors.error(HttpStatus.SERVICE_UNAVAILABLE, "retry_later");
        }
    }
}
