package dev.tsk.auth.subscription.enforce;

/**
 * Which version of a plan a subscriber is on after an admin edits the plan. {@code KEEP_VERSION}: the one they bought,
 * until they change plan. {@code ON_RENEWAL}: the current one from their next paid period. {@code IMMEDIATE}: always the
 * current one.
 */
public enum PlanChangePolicy { KEEP_VERSION, ON_RENEWAL, IMMEDIATE }
