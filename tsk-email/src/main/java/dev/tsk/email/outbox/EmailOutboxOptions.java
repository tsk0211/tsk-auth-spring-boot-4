package dev.tsk.email.outbox;

import dev.tsk.email.async.EmailAsyncExecutor;

/**
 * What the {@link EmailOutbox} does beyond storing and retrying.
 *
 * @param seal     how payloads are protected in the store
 * @param expiry   when a message is no longer worth sending
 * @param fallback when set and the store cannot be reached, a message gets one direct attempt on this executor
 *                 instead of being lost; when {@code null}, the store's error goes to the caller
 */
public record EmailOutboxOptions(PayloadSeal seal, ExpiryPolicy expiry, EmailAsyncExecutor fallback) {
    public static final EmailOutboxOptions DEFAULT = new EmailOutboxOptions(PayloadSeal.NONE, ExpiryPolicy.NEVER, null);

    public EmailOutboxOptions {
        if (seal == null) seal = PayloadSeal.NONE;
        if (expiry == null) expiry = ExpiryPolicy.NEVER;
    }
}
