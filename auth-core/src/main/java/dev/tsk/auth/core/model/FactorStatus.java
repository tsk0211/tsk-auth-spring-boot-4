package dev.tsk.auth.core.model;

/** Lifecycle of a {@link Factor}: enrolled but not yet proven, or usable at login. */
public enum FactorStatus {
    /** Set up started; the user has not yet proved possession (first code / attestation). Never used at login. */
    PENDING,
    /** Proved and usable as a second factor. */
    ACTIVE
}
