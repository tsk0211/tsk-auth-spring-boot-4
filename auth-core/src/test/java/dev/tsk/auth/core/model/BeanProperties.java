package dev.tsk.auth.core.model;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Checks the stored-model contract the adapters rely on: every value a setter takes, its getter gives back unchanged,
 * so nothing is lost between a store and the services. Returns the properties it checked.
 */
final class BeanProperties {

    private BeanProperties() {
    }

    static List<String> assertEachSetterIsReadBack(Object bean) throws Exception {
        List<String> checked = new ArrayList<>();
        for (Method setter : bean.getClass().getMethods()) {
            if (!setter.getName().startsWith("set") || setter.getParameterCount() != 1
                    || Modifier.isStatic(setter.getModifiers())) continue;
            String property = setter.getName().substring(3);
            Method getter = getter(bean.getClass(), property);
            if (getter == null) continue;
            Object value = sample(setter.getParameterTypes()[0], property);
            if (value == null) continue;
            setter.invoke(bean, value);
            assertThat(getter.invoke(bean)).as(bean.getClass().getSimpleName() + "." + property).isEqualTo(value);
            checked.add(property);
        }
        return checked;
    }

    private static Method getter(Class<?> type, String property) {
        for (String prefix : new String[] {"get", "is"}) {
            try {
                return type.getMethod(prefix + property);
            } catch (NoSuchMethodException ignored) {
                // try the next prefix
            }
        }
        return null;
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static Object sample(Class<?> type, String property) {
        if (type == String.class) return property.toLowerCase() + "-value";
        if (type == boolean.class || type == Boolean.class) return true;
        if (type == int.class || type == Integer.class) return 7;
        if (type == long.class || type == Long.class) return 7L;
        if (type == double.class || type == Double.class) return 1.5d;
        if (type == Instant.class) return Instant.parse("2026-12-19T10:00:00Z");
        if (type == List.class) return new ArrayList<>(List.of("a", "b"));
        if (type == Set.class) return new HashSet<>(Set.of("a"));
        if (type == Map.class) return new HashMap<>(Map.of("k", "v"));
        if (type.isEnum()) return type.getEnumConstants()[type.getEnumConstants().length - 1];
        return null;
    }
}
