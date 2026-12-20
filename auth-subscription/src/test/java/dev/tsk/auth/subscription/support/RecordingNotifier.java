package dev.tsk.auth.subscription.support;

import dev.tsk.auth.subscription.notify.SubscriptionNotifier;

import java.util.ArrayList;
import java.util.List;

/** Keeps each notice as text, e.g. {@code "paymentFailed u1 pro"}. */
public final class RecordingNotifier implements SubscriptionNotifier {

    public final List<String> sent = new ArrayList<>();

    @Override public void started(String userId, String plan, boolean trial) { sent.add("started " + userId + " " + plan + " " + trial); }
    @Override public void renewed(String userId, String plan) { sent.add("renewed " + userId + " " + plan); }
    @Override public void paymentFailed(String userId, String plan) { sent.add("paymentFailed " + userId + " " + plan); }
    @Override public void removed(String userId, String plan, String reason) { sent.add("removed " + userId + " " + plan + " " + reason); }
    @Override public void cancelled(String userId, String plan) { sent.add("cancelled " + userId + " " + plan); }
    @Override public void expired(String userId, String plan, String reason) { sent.add("expired " + userId + " " + plan + " " + reason); }
    @Override public void limitReached(String userId, String quota, long limit) { sent.add("limit " + userId + " " + quota + " " + limit); }
}
