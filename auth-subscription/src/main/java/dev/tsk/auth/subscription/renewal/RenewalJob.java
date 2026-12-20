package dev.tsk.auth.subscription.renewal;

/** Looks at subscriptions whose period ended and settles each: renewed, asked to pay again, removed or ended. */
public interface RenewalJob {

    /** One pass; returns how many subscriptions it changed. */
    int runOnce();
}
