package dev.tsk.payments.process;

/**
 * Housekeeping that runs every {@code tsk.payments.expiry-job.interval}: closes payments past their expiry at the gateway
 * and marks them EXPIRED (settling any the gateway says were paid in time, in case a webhook was lost), and retries grants
 * that failed earlier.
 */
public interface PaymentExpiryJob {

    void runOnce();
}
