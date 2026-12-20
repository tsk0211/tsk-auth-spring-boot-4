package dev.tsk.auth.autoconfigure.user;

import com.fasterxml.jackson.databind.JavaType;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.autoconfigure.user.UserFields.Field;
import dev.tsk.auth.core.model.BaseUser;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validator;

import java.lang.reflect.Type;
import java.time.temporal.Temporal;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Moves the application's own user fields between JSON and the user class: reading them for the profile, and applying
 * them at sign-up and on {@code PATCH}. The developer writes the fields and, if they like, Bean Validation annotations
 * on them ({@code @NotBlank}, {@code @Size}, {@code @Pattern}, ...); nothing else.
 *
 * <p><b>Nothing touches the user until everything is valid.</b> Every submitted value is first converted to the field's
 * declared type and checked against its constraints; only if all of them pass are the values written. A bad request
 * therefore cannot leave a half-updated user behind.
 *
 * <p><b>Sensitive and read-only fields are not writable</b> ({@link UserFields}): a request that names one has that value
 * dropped as if the field did not exist. With {@code tsk.auth.user.unknown-fields=reject} unknown names are a 400 instead,
 * and a sensitive field is reported exactly like an unknown one so the response never confirms it exists.
 */
public class UserFieldBinder {

    private final UserFields fields;
    private final ObjectMapper mapper;
    private final Validator validator;     // null: constraints are not enforced
    private final boolean rejectUnknown;

    public UserFieldBinder(UserFields fields, ObjectMapper mapper, Validator validator, boolean rejectUnknown) {
        this.fields = fields;
        this.mapper = mapper;
        this.validator = validator;
        this.rejectUnknown = rejectUnknown;
    }

    /** A binder that does nothing: custom fields are switched off. */
    public static UserFieldBinder disabled(UserFields fields) {
        return new UserFieldBinder(UserFields.none(fields.userClass()), new ObjectMapper(), null, false);
    }

    /** The custom fields a client may see. Empty when there are none, or the user is not the application's class. */
    public Map<String, Object> read(BaseUser user) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (!fields.appliesTo(user)) return out;
        for (Field f : fields.all().values()) {
            if (f.readable()) out.put(f.name(), f.get(user));
        }
        return out;
    }

    /**
     * Applies the custom fields sent with a sign-up. Fields that were not sent still have to satisfy their constraints
     * (a {@code @NotBlank} field the client left out is an error).
     *
     * @throws UserFieldException with one message per bad field
     */
    public void onRegister(BaseUser user, Map<String, Object> input) {
        if (fields.isEmpty() || !fields.appliesTo(user)) return;
        Map<String, Object> converted = new LinkedHashMap<>();
        Map<String, String> errors = new LinkedHashMap<>();
        convertAndCheck(input == null ? Map.of() : input, converted, errors);
        if (!errors.isEmpty()) throw new UserFieldException(errors);

        converted.forEach((name, value) -> fields.all().get(name).set(user, value));

        // The fields that were not sent: whatever the new user holds for them must still be valid.
        if (validator != null) {
            for (Field f : fields.all().values()) {
                if (!f.writable() || converted.containsKey(f.name())) continue;
                for (ConstraintViolation<?> v : validator.validateProperty(user, f.name())) errors.putIfAbsent(f.name(), v.getMessage());
            }
            if (!errors.isEmpty()) throw new UserFieldException(errors);
        }
    }

    /**
     * Applies the custom fields sent with a {@code PATCH}: only the ones sent change.
     *
     * @return the names of the fields whose value actually changed
     * @throws UserFieldException with one message per bad field; the user is left untouched
     */
    public List<String> onUpdate(BaseUser user, Map<String, Object> input) {
        if (fields.isEmpty() || !fields.appliesTo(user) || input == null || input.isEmpty()) return List.of();
        Map<String, Object> converted = new LinkedHashMap<>();
        Map<String, String> errors = new LinkedHashMap<>();
        convertAndCheck(input, converted, errors);
        if (!errors.isEmpty()) throw new UserFieldException(errors);

        List<String> changed = new ArrayList<>();
        converted.forEach((name, value) -> {
            Field f = fields.all().get(name);
            if (!Objects.equals(f.get(user), value)) changed.add(name);
            f.set(user, value);
        });
        return changed;
    }

    // ── conversion and validation, without touching the user ──────────────────

    private void convertAndCheck(Map<String, Object> input, Map<String, Object> converted, Map<String, String> errors) {
        for (Map.Entry<String, Object> e : input.entrySet()) {
            Field f = fields.all().get(e.getKey());
            if (f == null || !f.writable()) {
                // sensitive, read-only and unknown look the same from outside
                if (rejectUnknown) errors.put(e.getKey(), "is not a known field");
                continue;
            }
            try {
                Object value = convert(e.getValue(), f.type());
                if (value == null && isPrimitive(f.type())) {
                    errors.put(f.name(), "must not be null");
                    continue;
                }
                String violation = firstViolation(f, value);
                if (violation != null) errors.put(f.name(), violation);
                else converted.put(f.name(), value);
            } catch (IllegalArgumentException ex) {
                errors.put(f.name(), describeTypeError(f.type()));
            }
        }
    }

    private Object convert(Object raw, Type target) {
        if (raw == null) return null;
        JavaType type = mapper.getTypeFactory().constructType(target);
        return mapper.convertValue(raw, type);
    }

    private String firstViolation(Field f, Object value) {
        if (validator == null) return null;
        Set<? extends ConstraintViolation<?>> violations = validator.validateValue(fields.userClass(), f.name(), value);
        return violations.isEmpty() ? null : violations.iterator().next().getMessage();
    }

    private static boolean isPrimitive(Type t) {
        return t instanceof Class<?> c && c.isPrimitive();
    }

    private static String describeTypeError(Type t) {
        if (t instanceof Class<?> c) {
            if (c.isEnum()) return "must be one of " + Arrays.toString(c.getEnumConstants());
            if (c == boolean.class || c == Boolean.class) return "must be true or false";
            if (Number.class.isAssignableFrom(c) || (c.isPrimitive() && c != char.class)) return "must be a number";
            if (Temporal.class.isAssignableFrom(c)) return "must be a valid ISO-8601 date or time";
            if (c == java.util.UUID.class) return "must be a valid UUID";
        }
        return "has the wrong type";
    }
}
