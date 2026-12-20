package dev.tsk.auth.autoconfigure.user;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.user.Sensitive;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.annotation.Annotation;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The fields the application added to its user class, worked out once at startup: which of them a client can see, and
 * which it can set.
 *
 * <p>A <b>custom field</b> is a field declared by the application's own class (or its own superclasses) below the library's
 * base user. Each is <i>readable</i> and <i>writable</i> unless it is
 * <ul>
 *   <li>{@link Sensitive} (or named in {@code tsk.auth.user.sensitive-fields}): neither, ever;</li>
 *   <li>named in {@code tsk.auth.user.read-only-fields}, or {@code final}: readable only.</li>
 * </ul>
 * Left out entirely, because they are not profile data: static and transient fields, ids and versions, and anything that
 * is a database relation or a reference to another entity (loading those inside a request is both a lazy-loading hazard
 * and an easy way to expose more than intended).
 *
 * <p>A custom field may not reuse the name of something the profile already carries ({@code email}, {@code role},
 * {@code providers}, ...): rename it, or mark it sensitive. That is checked here, at startup, not left for a client to find.
 */
public final class UserFields {

    private static final Logger log = LoggerFactory.getLogger(UserFields.class);

    /** What the profile and admin views already contain; a custom field may not shadow these. */
    static final Set<String> RESERVED = Set.of(
            "id", "email", "username", "name", "avatar", "phoneNumber", "phone", "status", "providers", "provider", "providerId",
            "emailVerified", "phoneVerified", "mfaEnabled", "mfaType", "role", "roles", "permissions", "createdAt",
            "updatedAt", "lastLoginAt", "deleted", "password", "relationships", "effectivePermissions");

    private static final Set<String> SKIPPED_MEMBER_ANNOTATIONS = Set.of(
            "jakarta.persistence.Id", "jakarta.persistence.EmbeddedId", "jakarta.persistence.Version",
            "jakarta.persistence.Transient", "jakarta.persistence.GeneratedValue",
            "jakarta.persistence.OneToMany", "jakarta.persistence.ManyToOne", "jakarta.persistence.OneToOne",
            "jakarta.persistence.ManyToMany", "jakarta.persistence.ElementCollection",
            "org.springframework.data.annotation.Id", "org.springframework.data.annotation.Version",
            "org.springframework.data.annotation.Transient", "org.springframework.data.mongodb.core.mapping.DBRef",
            "org.springframework.data.annotation.Reference");

    private static final Set<String> ENTITY_ANNOTATIONS = Set.of(
            "jakarta.persistence.Entity", "jakarta.persistence.MappedSuperclass",
            "org.springframework.data.mongodb.core.mapping.Document");

    /** One custom field. */
    public record Field(String name, java.lang.reflect.Field member, Type type, boolean readable, boolean writable) {

        Object get(Object user) {
            try {
                return member.get(user);
            } catch (IllegalAccessException e) {
                throw new IllegalStateException("[tsk-auth] cannot read user field " + name, e);
            }
        }

        void set(Object user, Object value) {
            try {
                member.set(user, value);
            } catch (IllegalAccessException e) {
                throw new IllegalStateException("[tsk-auth] cannot set user field " + name, e);
            }
        }
    }

    private final Class<? extends BaseUser> userClass;
    private final Map<String, Field> fields;

    private UserFields(Class<? extends BaseUser> userClass, Map<String, Field> fields) {
        this.userClass = userClass;
        this.fields = Collections.unmodifiableMap(fields);
    }

    /** No custom fields at all: the plain base user, or custom fields switched off. */
    public static UserFields none(Class<? extends BaseUser> userClass) {
        return new UserFields(userClass, Map.of());
    }

    /**
     * @param sensitiveNames   {@code tsk.auth.user.sensitive-fields}
     * @param readOnlyNames    {@code tsk.auth.user.read-only-fields}
     * @throws IllegalStateException if a custom field's name is one the profile already uses
     */
    public static UserFields of(Class<? extends BaseUser> userClass, Collection<String> sensitiveNames, Collection<String> readOnlyNames) {
        Set<String> sensitive = new LinkedHashSet<>(sensitiveNames);
        Set<String> readOnly = new LinkedHashSet<>(readOnlyNames);

        List<Class<?>> chain = new ArrayList<>();
        for (Class<?> c = userClass; c != null && c != BaseUser.class && c != Object.class; c = c.getSuperclass()) {
            if (!libraryOwned(c)) chain.add(0, c);   // superclass fields first
        }

        Map<String, Field> found = new LinkedHashMap<>();
        for (Class<?> c : chain) {
            for (java.lang.reflect.Field f : c.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers()) || Modifier.isTransient(f.getModifiers()) || f.isSynthetic()) continue;
                if (skippedByPersistence(f) || refersToEntity(f)) continue;

                String name = f.getName();
                boolean isSensitive = f.isAnnotationPresent(Sensitive.class) || getterIsSensitive(c, name) || sensitive.contains(name);
                if (RESERVED.contains(name) && !isSensitive) {
                    throw new IllegalStateException("[tsk-auth] The user class " + userClass.getName() + " has a field '" + name
                            + "', which the profile already uses for something else. Rename it, or mark it @Sensitive "
                            + "(or list it in tsk.auth.user.sensitive-fields) to keep it out of the endpoints.");
                }
                f.setAccessible(true);
                boolean writable = !isSensitive && !readOnly.contains(name) && !Modifier.isFinal(f.getModifiers());
                found.put(name, new Field(name, f, f.getGenericType(), !isSensitive, writable));
            }
        }

        for (String n : sensitive) if (!found.containsKey(n)) log.warn("[tsk-auth] tsk.auth.user.sensitive-fields names '{}', but {} has no such field.", n, userClass.getSimpleName());
        for (String n : readOnly) if (!found.containsKey(n)) log.warn("[tsk-auth] tsk.auth.user.read-only-fields names '{}', but {} has no such field.", n, userClass.getSimpleName());

        UserFields result = new UserFields(userClass, found);
        result.logSummary();
        return result;
    }

    public Class<? extends BaseUser> userClass() { return userClass; }

    public Map<String, Field> all() { return fields; }

    public boolean isEmpty() { return fields.isEmpty(); }

    /** True when the user is an instance of the class these fields belong to. */
    boolean appliesTo(BaseUser user) {
        return user != null && userClass.isInstance(user);
    }

    private void logSummary() {
        if (fields.isEmpty()) return;
        StringBuilder sb = new StringBuilder();
        fields.values().forEach(f -> sb.append(sb.length() == 0 ? "" : ", ").append(f.name())
                .append(!f.readable() ? " (sensitive: never read or written)" : f.writable() ? " (read, write)" : " (read only)"));
        log.info("[tsk-auth] Custom fields of {}: {}", userClass.getSimpleName(), sb);
    }

    // ── what counts as a custom field ─────────────────────────────────────────

    private static boolean libraryOwned(Class<?> c) {
        String n = c.getName();
        return n.startsWith("dev.tsk.auth.core.") || n.startsWith("dev.tsk.auth.adapter.");
    }

    private static boolean skippedByPersistence(java.lang.reflect.Field f) {
        for (Annotation a : f.getAnnotations()) if (SKIPPED_MEMBER_ANNOTATIONS.contains(a.annotationType().getName())) return true;
        return false;
    }

    /** A relation to another entity, directly or inside a collection or map. */
    private static boolean refersToEntity(java.lang.reflect.Field f) {
        if (isEntity(f.getType())) return true;
        Type generic = f.getGenericType();
        if (generic instanceof ParameterizedType p) {
            for (Type arg : p.getActualTypeArguments()) {
                if (arg instanceof Class<?> c && isEntity(c)) return true;
            }
        }
        return false;
    }

    private static boolean isEntity(Class<?> c) {
        for (Annotation a : c.getAnnotations()) if (ENTITY_ANNOTATIONS.contains(a.annotationType().getName())) return true;
        return false;
    }

    private static boolean getterIsSensitive(Class<?> c, String field) {
        String cap = field.substring(0, 1).toUpperCase(Locale.ROOT) + field.substring(1);
        for (String prefix : new String[] {"get", "is"}) {
            try {
                Method m = c.getDeclaredMethod(prefix + cap);
                if (m.isAnnotationPresent(Sensitive.class)) return true;
            } catch (NoSuchMethodException ignored) {
                // no such getter
            }
        }
        return false;
    }
}
