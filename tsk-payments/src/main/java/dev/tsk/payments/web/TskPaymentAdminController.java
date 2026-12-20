package dev.tsk.payments.web;

import dev.tsk.payments.model.PaymentStatus;
import dev.tsk.payments.port.PaymentAccess;
import dev.tsk.payments.port.PaymentStore;
import dev.tsk.payments.service.PaymentsToggle;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

import java.security.Principal;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/** Default {@link PaymentAdminApi}. */
@RestController
public class TskPaymentAdminController implements PaymentAdminApi {

    private static final Logger log = LoggerFactory.getLogger(TskPaymentAdminController.class);

    private final PaymentStore store;
    private final PaymentsToggle toggle;
    private final PaymentAccess access;

    public TskPaymentAdminController(PaymentStore store, PaymentsToggle toggle, PaymentAccess access) {
        this.store = store;
        this.toggle = toggle;
        this.access = access;
    }

    @Override
    public ResponseEntity<?> settings(Principal principal) {
        if (!access.canAdminister(principal)) return forbidden();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("acceptingPayments", toggle.acceptingPayments());
        out.put("switchable", toggle.switchable());
        return ResponseEntity.ok(out);
    }

    @Override
    public ResponseEntity<?> updateSettings(SettingsBody body, Principal principal) {
        if (!access.canAdminister(principal)) return forbidden();
        return PaymentErrors.run(() -> {
            toggle.set(body == null ? null : body.acceptingPayments(), principal.getName());
            log.info("[tsk-payments] {} set accepting payments to {}", principal.getName(), body == null ? null : body.acceptingPayments());
            return settings(principal);
        });
    }

    @Override
    public ResponseEntity<?> byStatus(String status, int limit, Principal principal) {
        if (!access.canAdminister(principal)) return forbidden();
        PaymentStatus s;
        try {
            s = PaymentStatus.valueOf(status.toUpperCase(Locale.ROOT));
        } catch (RuntimeException e) {
            return PaymentErrors.error(HttpStatus.BAD_REQUEST, "unknown_status");
        }
        return ResponseEntity.ok(store.findByStatus(s, clamp(limit)).stream().map(AdminPaymentView::of).toList());
    }

    @Override
    public ResponseEntity<?> payment(String paymentId, Principal principal) {
        if (!access.canAdminister(principal)) return forbidden();
        return store.find(paymentId).<ResponseEntity<?>>map(p -> ResponseEntity.ok(AdminPaymentView.of(p)))
                .orElseGet(() -> PaymentErrors.error(HttpStatus.NOT_FOUND, "unknown_payment"));
    }

    @Override
    public ResponseEntity<?> buyer(String buyerId, int limit, Principal principal) {
        if (!access.canAdminister(principal)) return forbidden();
        return ResponseEntity.ok(store.forBuyer(buyerId, clamp(limit)).stream().map(AdminPaymentView::of).toList());
    }

    private static int clamp(int limit) {
        return Math.min(Math.max(1, limit), 200);
    }

    private static ResponseEntity<?> forbidden() {
        return PaymentErrors.error(HttpStatus.FORBIDDEN, "forbidden");
    }
}
