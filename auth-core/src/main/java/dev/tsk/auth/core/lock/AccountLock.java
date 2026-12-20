package dev.tsk.auth.core.lock;

/**
 * The full account lock: after too many failed sign-ins the account is refused on every device, including ones the
 * user is already signed in on, until the owner proves they hold the account's email (see {@link AccountUnlock}).
 *
 * <p>Replace it by registering your own {@code AccountLock} bean, for example to keep the lock in another store.
 */
public interface AccountLock {

    /** The user status a locked account carries in the default implementation. */
    String LOCKED_STATUS = "LOCKED";

    /** The rate-limiter key that counts one account's failed sign-ins; unlocking clears it. */
    static String failureKey(String userId) {
        return "acct-fail:" + userId;
    }

    /** Whether the account is locked now. False for an unknown account. */
    boolean isLocked(String userId);

    /**
     * Locks the account and ends its sessions.
     *
     * @return true only when this call locked it; false when it was already locked or cannot be locked
     *         (unknown, suspended or deleted)
     */
    boolean lock(String userId);

    /**
     * Lifts the lock and clears the account's failure count.
     *
     * @return true when the account was locked and now is not
     */
    boolean unlock(String userId);
}
