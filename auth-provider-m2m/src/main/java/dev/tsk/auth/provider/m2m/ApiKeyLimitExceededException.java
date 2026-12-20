package dev.tsk.auth.provider.m2m;

/** Thrown when creating a key would exceed the user's allowed number of active API keys. */
public class ApiKeyLimitExceededException extends RuntimeException {

    private final int limit;

    public ApiKeyLimitExceededException(int limit) {
        super("API key limit reached (" + limit + " active keys)");
        this.limit = limit;
    }

    /** The maximum number of active keys the user may hold. */
    public int limit() { return limit; }
}
