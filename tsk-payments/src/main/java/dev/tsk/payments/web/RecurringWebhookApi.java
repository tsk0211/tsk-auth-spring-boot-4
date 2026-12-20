package dev.tsk.payments.web;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;

/**
 * Recurring-billing webhooks: {@code POST /tsk/payments/webhook/{provider}/recurring}. Register this URL in the gateway's
 * dashboard for its subscription events (Stripe: {@code checkout.session.completed}, {@code invoice.paid},
 * {@code invoice.payment_failed}, {@code customer.subscription.deleted}; Razorpay: {@code subscription.*}).
 */
@RequestMapping("${tsk.payments.webhook.path:/tsk/payments/webhook}")
public interface RecurringWebhookApi {

    @PostMapping("/{provider}/recurring")
    ResponseEntity<?> receive(@PathVariable("provider") String provider, HttpServletRequest request);
}
