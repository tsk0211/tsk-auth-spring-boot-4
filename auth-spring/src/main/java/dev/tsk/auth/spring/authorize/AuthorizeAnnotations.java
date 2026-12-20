package dev.tsk.auth.spring.authorize;

import org.springframework.aop.support.AopUtils;
import org.springframework.core.annotation.AnnotatedElementUtils;

import java.lang.reflect.Method;

/**
 * Finds {@link Authorize} the same way for the pointcut, the interceptor and the startup check: on the implementing
 * method first, then on any interface or superclass method it overrides. One lookup rule in one place, so the method
 * that decides whether a call is intercepted and the method that decides what is checked can never disagree.
 */
final class AuthorizeAnnotations {

    private AuthorizeAnnotations() {
    }

    /** The method that will actually run on {@code targetClass}, or {@code method} itself when there is no target. */
    static Method mostSpecific(Method method, Class<?> targetClass) {
        return targetClass == null ? method : AopUtils.getMostSpecificMethod(method, targetClass);
    }

    /** The {@code @Authorize} that governs a call to {@code method} on {@code targetClass}, or {@code null}. */
    static Authorize find(Method method, Class<?> targetClass) {
        Method specific = mostSpecific(method, targetClass);
        Authorize found = AnnotatedElementUtils.findMergedAnnotation(specific, Authorize.class);
        if (found == null && specific != method) {
            found = AnnotatedElementUtils.findMergedAnnotation(method, Authorize.class);
        }
        return found;
    }
}
