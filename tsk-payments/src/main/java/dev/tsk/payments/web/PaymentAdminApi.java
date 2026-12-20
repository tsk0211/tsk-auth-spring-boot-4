package dev.tsk.payments.web;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.security.Principal;

/**
 * Admin view of payments, on only with {@code tsk.payments.admin.enabled=true}; callers need one of
 * {@code tsk.payments.admin.authorities} (or whatever your {@link dev.tsk.payments.port.PaymentAccess} decides).
 * <pre>
 *   GET /tsk/payments/admin/settings                  is the runtime switch on
 *   PUT /tsk/payments/admin/settings                  {"acceptingPayments": false}   (null = back to the default)
 *   GET /tsk/payments/admin/payments?status=REFUND_DUE  payments in a status, newest first
 *   GET /tsk/payments/admin/payments/{id}
 *   GET /tsk/payments/admin/buyers/{buyerId}/payments
 * </pre>
 */
@RequestMapping("${tsk.payments.base-path:/tsk/payments}/admin")
public interface PaymentAdminApi {

    record SettingsBody(Boolean acceptingPayments) { }

    @GetMapping("/settings")
    ResponseEntity<?> settings(Principal principal);

    @PutMapping("/settings")
    ResponseEntity<?> updateSettings(@RequestBody SettingsBody body, Principal principal);

    @GetMapping("/payments")
    ResponseEntity<?> byStatus(@RequestParam("status") String status, @RequestParam(defaultValue = "50") int limit, Principal principal);

    @GetMapping("/payments/{paymentId}")
    ResponseEntity<?> payment(@PathVariable("paymentId") String paymentId, Principal principal);

    @GetMapping("/buyers/{buyerId}/payments")
    ResponseEntity<?> buyer(@PathVariable("buyerId") String buyerId, @RequestParam(defaultValue = "50") int limit, Principal principal);
}
