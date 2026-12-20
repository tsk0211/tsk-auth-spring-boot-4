package dev.tsk.auth.core.lock;

/**
 * Lifting an {@link AccountLock} with a one-time code sent to the account's email. Both requests answer the same way
 * whether or not the address belongs to a locked account, so they cannot be used to find out who has an account.
 *
 * <p>Replace it by registering your own {@code AccountUnlock} bean.
 */
public interface AccountUnlock {

    /** Sends a fresh code when {@code email} belongs to a locked account; does nothing visible otherwise. */
    void sendCode(String email);

    /** Sends a fresh code to the owner of a just-locked account. */
    void sendCodeToUser(String userId);

    /**
     * Checks a code and, when it matches, unlocks the account.
     *
     * @return true when the account is now unlocked
     */
    boolean confirm(String email, String code);
}
