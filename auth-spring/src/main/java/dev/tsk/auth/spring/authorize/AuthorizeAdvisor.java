package dev.tsk.auth.spring.authorize;

import org.aopalliance.aop.Advice;
import org.aopalliance.intercept.MethodInterceptor;
import org.springframework.aop.Pointcut;
import org.springframework.aop.support.AbstractPointcutAdvisor;
import org.springframework.aop.support.StaticMethodMatcherPointcut;
import org.springframework.beans.factory.ObjectFactory;
import org.springframework.core.Ordered;

import java.lang.reflect.Method;

/**
 * Applies {@link AuthorizeAspect} to every bean method that carries {@link Authorize}, directly or through the interface
 * method it implements.
 *
 * <p>Runs ahead of {@code @Transactional} and {@code @Cacheable} (both default to the lowest precedence), so a refused
 * call never opens a transaction and a cached result is never handed to a caller who may not see it.
 *
 * <p>The interceptor is looked up on first use, not when this advisor is created. Advisors are created very early, and
 * resolving the policy engine then would drag its storage beans in before the other post-processors are ready.
 */
public class AuthorizeAdvisor extends AbstractPointcutAdvisor {

    /** Outside the transaction and cache advice, leaving room for an application advisor to go even earlier. */
    public static final int DEFAULT_ORDER = Ordered.HIGHEST_PRECEDENCE + 100;

    private final Pointcut pointcut = new AuthorizePointcut();
    private final Advice advice;

    public AuthorizeAdvisor(ObjectFactory<? extends MethodInterceptor> interceptor) {
        this.advice = (MethodInterceptor) invocation -> interceptor.getObject().invoke(invocation);
        setOrder(DEFAULT_ORDER);
    }

    @Override
    public Pointcut getPointcut() {
        return pointcut;
    }

    @Override
    public Advice getAdvice() {
        return advice;
    }

    /** Matches a method when {@link AuthorizeAnnotations#find} finds {@code @Authorize} for it. */
    static final class AuthorizePointcut extends StaticMethodMatcherPointcut {
        @Override
        public boolean matches(Method method, Class<?> targetClass) {
            return AuthorizeAnnotations.find(method, targetClass) != null;
        }
    }
}
