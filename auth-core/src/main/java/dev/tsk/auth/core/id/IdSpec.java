package dev.tsk.auth.core.id;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * How one kind of id looks: {@code prefix + time(front) + random + time(back)}.
 *
 * The time token is the generation time in milliseconds, masked and split in two so no part of the
 * id reads as a date; it exists only so the owner can ask "when was this made" (see
 * {@link TskIdGenerator}). Uniqueness comes entirely from the random part.
 */
public record IdSpec(String prefix, IdCase letters, int randomLength) {

    public static final int DEFAULT_RANDOM_LENGTH = 32;
    public static final int MIN_ENTROPY_BITS = 100;

    /** Milliseconds must fit the time token for about 2,200 years from 1970. */
    private static final long TIME_RANGE = 1L << 46;

    private static final Pattern PREFIX_PATTERN = Pattern.compile("[A-Za-z0-9]{1,4}");

    public IdSpec {
        Objects.requireNonNull(letters, "letters");
        if (prefix == null || !PREFIX_PATTERN.matcher(prefix).matches()) {
            throw new IllegalArgumentException("id prefix must be 1 to 4 letters or digits: '" + prefix + "'");
        }
        if (randomLength * (Math.log(letters.size()) / Math.log(2)) < MIN_ENTROPY_BITS) {
            throw new IllegalArgumentException("id '" + prefix + "' has only about "
                    + (int) (randomLength * (Math.log(letters.size()) / Math.log(2)))
                    + " random bits; at least " + MIN_ENTROPY_BITS + " are required");
        }
    }

    public static IdSpec of(String prefix) {
        return new IdSpec(prefix, IdCase.MIXED, DEFAULT_RANDOM_LENGTH);
    }

    public static IdSpec of(String prefix, IdCase letters) {
        return new IdSpec(prefix, letters, DEFAULT_RANDOM_LENGTH);
    }

    public static IdSpec from(GeneratedId annotation) {
        return new IdSpec(annotation.prefix(), annotation.letters(), annotation.randomLength());
    }

    /** Number of characters in the (split) time token for this alphabet. */
    public int timeLength() {
        long reach = 1;
        int length = 0;
        while (reach < TIME_RANGE) {
            reach *= letters.size();
            length++;
        }
        return length;
    }

    /** {@code letters.size() ^ timeLength()}: the modulus the time token lives in. */
    long timeModulus() {
        long m = 1;
        for (int i = 0; i < timeLength(); i++) m *= letters.size();
        return m;
    }

    /** Characters of the time token placed before the random part; the rest goes after it. */
    int timeFrontLength() {
        return timeLength() / 2;
    }

    public int totalLength() {
        return prefix.length() + timeLength() + randomLength;
    }
}
