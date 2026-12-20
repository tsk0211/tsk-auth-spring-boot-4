package dev.tsk.auth.autoconfigure.user;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A custom user field in a request is not acceptable (wrong type, fails a validation annotation, or is unknown while
 * {@code tsk.auth.user.unknown-fields=reject}). Carries one message per field and maps to a 400 with the same shape as
 * every other validation error: {@code {success:false, message, errors:{field: message}}}.
 */
public class UserFieldException extends RuntimeException {

    private final Map<String, String> errors;

    public UserFieldException(Map<String, String> errors) {
        super(summary(errors));
        this.errors = new LinkedHashMap<>(errors);
    }

    public Map<String, String> errors() {
        return errors;
    }

    /** The response body for a 400. */
    public Map<String, Object> body() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", false);
        body.put("message", getMessage());
        body.put("errors", errors);
        return body;
    }

    private static String summary(Map<String, String> errors) {
        return errors.size() == 1 ? errors.values().iterator().next() : "Validation failed";
    }
}
