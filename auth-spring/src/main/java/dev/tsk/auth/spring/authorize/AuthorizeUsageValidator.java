package dev.tsk.auth.spring.authorize;

import org.springframework.beans.BeansException;
import org.springframework.beans.factory.BeanInitializationException;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.util.ClassUtils;
import org.springframework.util.ReflectionUtils;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Logger;

/**
 * Stops the application from starting when {@link Authorize} sits on a bean method a Spring proxy can never intercept:
 * a {@code private}, {@code final} or {@code static} method. Such an annotation looks like protection and does nothing,
 * so every caller would run the method unchecked.
 *
 * <p>With {@code strict = false} the problem is logged as a warning instead (for migrating an existing codebase).
 * Each bean class is inspected once.
 */
public class AuthorizeUsageValidator implements BeanPostProcessor {

    private static final Logger log = Logger.getLogger(AuthorizeUsageValidator.class.getName());

    private final boolean strict;
    private final Map<Class<?>, Boolean> inspected = new ConcurrentHashMap<>();

    public AuthorizeUsageValidator(boolean strict) {
        this.strict = strict;
    }

    @Override
    public Object postProcessBeforeInitialization(Object bean, String beanName) throws BeansException {
        Class<?> type = ClassUtils.getUserClass(bean.getClass());
        if (inspected.putIfAbsent(type, Boolean.TRUE) == null) {
            List<String> problems = unreachable(type);
            if (!problems.isEmpty()) {
                String message = "@Authorize on bean '" + beanName + "' cannot be enforced, because a Spring proxy cannot "
                        + "intercept private, final or static methods: " + String.join(", ", problems)
                        + ". Make the method public (or protected) and non-final, or move the check to a method that is.";
                if (strict) {
                    throw new BeanInitializationException(message);
                }
                log.warning("[tsk-auth] " + message);
            }
        }
        return bean;
    }

    static List<String> unreachable(Class<?> type) {
        List<String> problems = new ArrayList<>();
        ReflectionUtils.doWithMethods(type, method -> {
            if (method.isAnnotationPresent(Authorize.class) && !interceptable(method)) {
                problems.add(method.getDeclaringClass().getSimpleName() + "." + method.getName() + "()");
            }
        }, method -> !method.isSynthetic() && method.getDeclaringClass() != Object.class);
        return problems;
    }

    private static boolean interceptable(Method method) {
        int m = method.getModifiers();
        return !Modifier.isPrivate(m) && !Modifier.isFinal(m) && !Modifier.isStatic(m);
    }
}
