package dev.tsk.auth.subscription.renewal;

/** Applies what a gateway reported to the user's subscription. Replace the bean to change the rules. */
public interface RenewalHandler {

    void handle(RenewalNotice notice);
}
