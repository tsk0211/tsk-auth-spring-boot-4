package dev.tsk.payments.web;

import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.port.PaymentAccess;
import dev.tsk.payments.service.CreatePaymentRequest;
import dev.tsk.payments.service.PaymentCreated;
import dev.tsk.payments.service.PaymentService;
import dev.tsk.payments.service.PaymentsToggle;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

import java.security.Principal;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/** Default {@link PaymentApi}. Every route needs a signed-in buyer. */
@RestController
public class TskPaymentController implements PaymentApi {

    private final PaymentService payments;
    private final PaymentAccess access;
    private final PaymentsToggle toggle;
    private final Set<PaymentMethod> methods;
    private final boolean qrEnabled;
    private final String defaultCurrency;

    public TskPaymentController(PaymentService payments, PaymentAccess access, PaymentsToggle toggle, Set<PaymentMethod> methods,
                                boolean qrEnabled, String defaultCurrency) {
        this.payments = payments;
        this.access = access;
        this.toggle = toggle;
        this.methods = Set.copyOf(methods);
        this.qrEnabled = qrEnabled;
        this.defaultCurrency = defaultCurrency;
    }

    @Override
    public ResponseEntity<?> create(CreateBody body, Principal principal) {
        String buyer = access.buyerId(principal);
        if (buyer == null) return PaymentErrors.unauthorized();
        if (body == null) return PaymentErrors.error(HttpStatus.BAD_REQUEST, "item_required");
        return PaymentErrors.run(() -> {
            PaymentCreated created = payments.createPayment(buyer, new CreatePaymentRequest(body.itemType(), body.itemId(),
                    body.quantity(), body.currency(), body.method(), body.flow()));
            return ResponseEntity.status(HttpStatus.CREATED).body(PaymentView.of(created.payment(), created.clientData()));
        });
    }

    @Override
    public ResponseEntity<?> history(int limit, Principal principal) {
        String buyer = access.buyerId(principal);
        if (buyer == null) return PaymentErrors.unauthorized();
        return ResponseEntity.ok(payments.history(buyer, limit).stream().map(PaymentView::of).toList());
    }

    @Override
    public ResponseEntity<?> options(Principal principal) {
        if (access.buyerId(principal) == null) return PaymentErrors.unauthorized();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("acceptingPayments", toggle.acceptingPayments());
        out.put("methods", methods);
        out.put("flows", qrEnabled ? Set.of(PaymentFlow.CHECKOUT, PaymentFlow.QR) : Set.of(PaymentFlow.CHECKOUT));
        out.put("defaultCurrency", defaultCurrency);
        return ResponseEntity.ok(out);
    }

    @Override
    public ResponseEntity<?> get(String paymentId, Principal principal) {
        String buyer = access.buyerId(principal);
        if (buyer == null) return PaymentErrors.unauthorized();
        return payments.getStatus(paymentId, buyer).<ResponseEntity<?>>map(p -> ResponseEntity.ok(PaymentView.of(p)))
                .orElseGet(() -> PaymentErrors.error(HttpStatus.NOT_FOUND, "unknown_payment"));
    }

    @Override
    public ResponseEntity<?> cancel(String paymentId, Principal principal) {
        String buyer = access.buyerId(principal);
        if (buyer == null) return PaymentErrors.unauthorized();
        return PaymentErrors.run(() -> payments.cancel(paymentId, buyer).<ResponseEntity<?>>map(p -> ResponseEntity.ok(PaymentView.of(p)))
                .orElseGet(() -> PaymentErrors.error(HttpStatus.NOT_FOUND, "unknown_payment")));
    }
}
