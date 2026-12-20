package dev.tsk.auth.core.storage;

/**
 * Checks, before any store is used, that the storage adapter has the connection settings it needs. A failed check
 * throws {@link TskStorageSetupException}, so the application stops at startup with a message that names the
 * missing setting, rather than later with a driver timeout.
 *
 * Each adapter registers its own check. An application can replace it by declaring its own bean of this type, or
 * switch the built-in check off with {@code tsk.auth.storage.settings-check.enabled=false}.
 */
public interface TskStorageSettingsCheck {

    /**
     * @throws TskStorageSetupException when a required setting is missing
     */
    void check();
}
