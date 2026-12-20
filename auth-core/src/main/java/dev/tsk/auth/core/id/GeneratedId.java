package dev.tsk.auth.core.id;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks the id field (or getter) of a model and says how its id is generated.
 *
 * <pre>{@code
 * @GeneratedId(prefix = "US", letters = IdCase.UPPER)
 * private String id;
 * }</pre>
 *
 * The id is {@code prefix + time(front) + random + time(back)}; see {@link IdSpec}. A subclass
 * inherits the annotation and may override it by annotating its own id member.
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.FIELD, ElementType.METHOD})
public @interface GeneratedId {

    /** Fixed text in front of the id, 1 to 4 letters or digits, used exactly as written. */
    String prefix();

    /** Case of the random part. */
    IdCase letters() default IdCase.MIXED;

    /** Number of random characters. At least {@value IdSpec#MIN_ENTROPY_BITS} bits are required. */
    int randomLength() default IdSpec.DEFAULT_RANDOM_LENGTH;
}
