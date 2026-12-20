package dev.tsk.payments.recurring;

/**
 * A price to create at the gateway: {@code amountMinor} of {@code currency} every {@code intervalCount} {@code interval}s
 * ({@code DAY}, {@code WEEK}, {@code MONTH} or {@code YEAR}). {@code code} and {@code version} name it after the
 * application's own plan, which stays the source of truth.
 */
public record RecurringPlan(String code, int version, String name, String currency, long amountMinor, String interval,
                            int intervalCount) {

    public RecurringPlan {
        if (code == null || code.isBlank()) throw new IllegalArgumentException("code is required");
        if (currency == null || currency.isBlank()) throw new IllegalArgumentException("currency is required");
        if (amountMinor <= 0) throw new IllegalArgumentException("amountMinor must be positive");
        if (interval == null || interval.isBlank()) throw new IllegalArgumentException("interval is required");
        intervalCount = Math.max(1, intervalCount);
    }

    /** A stable key for idempotent creation: the same plan price never makes two gateway plans. */
    public String key() {
        return code + "-v" + version + "-" + currency + "-" + interval + "-" + intervalCount;
    }
}
