package dev.tsk.payments.web;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;

/**
 * Gateway webhooks: {@code POST /tsk/payments/webhook/{provider}} (path from {@code tsk.payments.webhook.path}). Register
 * one URL per gateway in its dashboard, for example {@code .../webhook/razorpay}. Each URL accepts only that gateway's
 * events, signed with its own secret.
 */
@RequestMapping("${tsk.payments.webhook.path:/tsk/payments/webhook}")
public interface PaymentWebhookApi {

    @PostMapping("/{provider}")
    ResponseEntity<?> receive(@PathVariable("provider") String provider, HttpServletRequest request);
}
