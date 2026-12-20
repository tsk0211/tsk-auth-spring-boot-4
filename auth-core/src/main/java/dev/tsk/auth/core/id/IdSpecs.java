package dev.tsk.auth.core.id;

/**
 * Ids that have no model class of their own to carry a {@link GeneratedId} annotation. Each prefix
 * is declared exactly once, here or on a model's id field. Persistent or secured ids are upper
 * case; short-lived ones are lower case.
 */
public final class IdSpecs {

    private IdSpecs() {}

    /** Short-lived, never stored as a record: lower case. */
    public static final IdSpec REQUEST       = IdSpec.of("rq", IdCase.LOWER);
    public static final IdSpec TOTP_SETUP    = IdSpec.of("ts", IdCase.LOWER);

    /** Persistent or part of stored audit data: upper case. */
    public static final IdSpec EVENT         = IdSpec.of("EV", IdCase.UPPER);
    public static final IdSpec RELATIONSHIP  = IdSpec.of("RL", IdCase.UPPER);
    public static final IdSpec POLICY        = IdSpec.of("PL", IdCase.UPPER);
    public static final IdSpec POLICY_KEY    = IdSpec.of("PK", IdCase.UPPER);
    public static final IdSpec POLICY_AUDIT  = IdSpec.of("PA", IdCase.UPPER);
    public static final IdSpec KEY_ROTATION  = IdSpec.of("RK", IdCase.UPPER);
    public static final IdSpec SUBSCRIPTION_HISTORY = IdSpec.of("SH", IdCase.UPPER);
}
