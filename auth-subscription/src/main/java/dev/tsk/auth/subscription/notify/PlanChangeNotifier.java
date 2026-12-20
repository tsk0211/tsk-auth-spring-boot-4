package dev.tsk.auth.subscription.notify;

/** Tells the plan administrators that a plan was created or changed. Implementations never throw. */
public interface PlanChangeNotifier {

    /** {@code change}: what happened, e.g. {@code created v1 ACTIVE}, {@code new version v3}, {@code status ACTIVE -> ARCHIVED}. */
    void planChanged(String planCode, String change, String actor);
}
