package dev.tsk.auth.subscription.lifecycle;

/** When a plan change takes effect: {@code NOW} (an upgrade, usually) or at the end of the paid period (a downgrade). */
public enum PlanChangeTiming { NOW, PERIOD_END }
