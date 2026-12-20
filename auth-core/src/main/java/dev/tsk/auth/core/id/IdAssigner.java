package dev.tsk.auth.core.id;

import dev.tsk.auth.core.port.IdGenerator;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.time.Instant;
import java.util.Optional;

/**
 * Reads {@link GeneratedId} from a model class and applies it: the prefix, case and length of a
 * kind of id are written once, on its id field, and every creation site just calls
 * {@link #assign(Object)}.
 *
 * Annotation lookup is cached per class. A subclass inherits the annotation of its superclass and
 * can override it by annotating its own id member.
 */
public final class IdAssigner {

    private static final ClassValue<Optional<Binding>> BINDINGS = new ClassValue<>() {
        @Override
        protected Optional<Binding> computeValue(Class<?> type) {
            return Optional.ofNullable(Binding.find(type));
        }
    };

    private final IdGenerator generator;

    public IdAssigner(IdGenerator generator) {
        this.generator = generator;
    }

    /**
     * An assigner on the default generator and its built-in time key. For standalone use and tests;
     * application wiring should inject the shared bean so a configured time key or a replaced
     * {@link IdGenerator} applies everywhere.
     */
    public static IdAssigner withDefaults() {
        return new IdAssigner(new TskIdGenerator());
    }

    public IdGenerator generator() {
        return generator;
    }

    /** Sets the annotated id if it is null or blank, then returns the same object. */
    public <T> T assign(T target) {
        Binding binding = binding(target.getClass());
        Object current = binding.read(target);
        if (current == null || current.toString().isBlank()) {
            binding.write(target, generator.generate(binding.spec));
        }
        return target;
    }

    /** A new id for the kind of id declared on {@code type}. */
    public String generate(Class<?> type) {
        return generator.generate(specOf(type));
    }

    public IdSpec specOf(Class<?> type) {
        return binding(type).spec;
    }

    public boolean isValid(Class<?> type, String id) {
        return generator.isValid(specOf(type), id);
    }

    public Optional<Instant> createdAt(Class<?> type, String id) {
        return generator.createdAt(specOf(type), id);
    }

    private static Binding binding(Class<?> type) {
        return BINDINGS.get(type).orElseThrow(() -> new IllegalArgumentException(
                type.getName() + " has no @GeneratedId field or getter"));
    }

    /** The annotated member and its accessors. */
    private static final class Binding {
        final IdSpec spec;
        final Field field;
        final Method getter;
        final Method setter;

        private Binding(IdSpec spec, Field field, Method getter, Method setter) {
            this.spec = spec;
            this.field = field;
            this.getter = getter;
            this.setter = setter;
        }

        static Binding find(Class<?> type) {
            for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
                for (Field f : c.getDeclaredFields()) {
                    GeneratedId a = f.getAnnotation(GeneratedId.class);
                    if (a != null) {
                        f.setAccessible(true);
                        return new Binding(IdSpec.from(a), f, null, null);
                    }
                }
                for (Method m : c.getDeclaredMethods()) {
                    GeneratedId a = m.getAnnotation(GeneratedId.class);
                    if (a != null && m.getParameterCount() == 0) {
                        return new Binding(IdSpec.from(a), null, m, setterFor(c, m));
                    }
                }
            }
            return null;
        }

        private static Method setterFor(Class<?> c, Method getter) {
            String name = getter.getName();
            String stem = name.startsWith("get") ? name.substring(3) : name.startsWith("is") ? name.substring(2) : name;
            try {
                return c.getMethod("set" + stem, getter.getReturnType());
            } catch (NoSuchMethodException e) {
                throw new IllegalStateException("@GeneratedId getter " + c.getName() + "." + name
                        + " needs a matching set" + stem + "(" + getter.getReturnType().getSimpleName() + ")", e);
            }
        }

        Object read(Object target) {
            try {
                return field != null ? field.get(target) : getter.invoke(target);
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException("cannot read id of " + target.getClass().getName(), e);
            }
        }

        void write(Object target, String value) {
            try {
                if (field != null) field.set(target, value);
                else setter.invoke(target, value);
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException("cannot set id of " + target.getClass().getName(), e);
            }
        }
    }
}
