package dev.tsk.payments.web;

import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.security.Principal;

/**
 * The signed-in buyer's payments. The buyer is always the signed-in user; the request names an item, never an amount.
 * <pre>
 *   POST /tsk/payments               {"itemType":"credits","itemId":"pack-100","quantity":1,"method":"UPI","flow":"QR"}
 *   GET  /tsk/payments               my payments, newest first   ?limit
 *   GET  /tsk/payments/{id}          one of my payments
 *   POST /tsk/payments/{id}/cancel   close an open payment
 *   GET  /tsk/payments/options       methods, flows and currency on offer
 * </pre>
 * The base path is {@code tsk.payments.base-path}. Replace the behaviour by registering a bean that implements this.
 */
@RequestMapping("${tsk.payments.base-path:/tsk/payments}")
public interface PaymentApi {

    /** The request body. */
    record CreateBody(String itemType, String itemId, Integer quantity, String currency, PaymentMethod method, PaymentFlow flow) { }

    @PostMapping
    ResponseEntity<?> create(@RequestBody CreateBody body, Principal principal);

    @GetMapping
    ResponseEntity<?> history(@RequestParam(defaultValue = "20") int limit, Principal principal);

    @GetMapping("/options")
    ResponseEntity<?> options(Principal principal);

    @GetMapping("/{paymentId}")
    ResponseEntity<?> get(@PathVariable("paymentId") String paymentId, Principal principal);

    @PostMapping("/{paymentId}/cancel")
    ResponseEntity<?> cancel(@PathVariable("paymentId") String paymentId, Principal principal);
}
