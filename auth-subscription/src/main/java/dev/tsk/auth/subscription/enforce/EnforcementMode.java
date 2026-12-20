package dev.tsk.auth.subscription.enforce;

/**
 * How strictly subscriptions are applied. {@code OFF}: never refuses anything and adds no warning. {@code WARN}: never
 * refuses anything, but logs it and puts a warning in the token claim. {@code ENFORCE}: refuses login and limits.
 */
public enum EnforcementMode { OFF, WARN, ENFORCE }
