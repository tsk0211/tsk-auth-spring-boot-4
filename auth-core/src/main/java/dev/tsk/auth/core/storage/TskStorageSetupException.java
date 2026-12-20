package dev.tsk.auth.core.storage;

import java.util.Objects;

/**
 * The storage setup is incomplete: a setting or a dependency the adapter needs is missing. Carries what is wrong and
 * what to do, which the startup failure report prints as its Description and Action.
 */
public class TskStorageSetupException extends IllegalStateException {

    private final String action;

    public TskStorageSetupException(String description, String action) {
        super(Objects.requireNonNull(description, "description"));
        this.action = Objects.requireNonNull(action, "action");
    }

    /** What the application owner should do to fix it. */
    public String getAction() {
        return action;
    }
}
