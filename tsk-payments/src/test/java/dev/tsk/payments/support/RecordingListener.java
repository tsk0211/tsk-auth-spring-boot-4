package dev.tsk.payments.support;

import dev.tsk.payments.api.TskPaymentListener;
import dev.tsk.payments.model.Payment;

import java.util.ArrayList;
import java.util.List;

/** Records what tsk-payments told the application. */
public class RecordingListener implements TskPaymentListener {

    public final List<String> calls = new ArrayList<>();

    @Override public boolean supports(String itemType) { return "credits".equals(itemType); }
    @Override public void onPaid(Payment p) { calls.add("paid:" + p.id()); }
    @Override public void onRevoked(Payment p) { calls.add("revoked:" + p.id()); }
    @Override public void onClosed(Payment p) { calls.add("closed:" + p.id()); }
    @Override public void onRefundDue(Payment p) { calls.add("refundDue:" + p.id()); }
}
