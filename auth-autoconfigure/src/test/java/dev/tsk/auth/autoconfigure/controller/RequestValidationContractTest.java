package dev.tsk.auth.autoconfigure.controller;

import jakarta.validation.Valid;
import org.junit.jupiter.api.Test;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;

import java.lang.annotation.Annotation;
import java.lang.reflect.Method;
import java.lang.reflect.Parameter;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guard rail for ISSUE-09: every {@code @RequestBody} parameter of every tsk-auth controller must be
 * {@code @Valid}. Adding an endpoint without validation fails this test, so the next endpoint can't
 * quietly reintroduce an unvalidated body.
 */
class RequestValidationContractTest {

    private static final List<Class<?>> CONTROLLERS = List.of(
            SessionsApi.class, RegistrationApi.class, RecoveriesApi.class, VerificationsApi.class,
            AccountApi.class, AccountFactorsApi.class, AccountEmailApi.class, UsernameApi.class, AdminUserApi.class,
            PolicyAdminApi.class, SigningKeyAdminApi.class, ResourceDiscoveryApi.class,
            JwksApi.class);

    @Test
    void everyRequestBodyParameterIsValidated() {
        List<String> unvalidated = new ArrayList<>();
        int bodies = 0;
        for (Class<?> controller : CONTROLLERS) {
            for (Method m : controller.getDeclaredMethods()) {
                if (!isHandler(m)) continue;
                for (Parameter p : m.getParameters()) {
                    if (p.isAnnotationPresent(RequestBody.class)) {
                        bodies++;
                        if (!p.isAnnotationPresent(Valid.class)) {
                            unvalidated.add(controller.getSimpleName() + "#" + m.getName() + "(" + p.getType().getSimpleName() + ")");
                        }
                    }
                }
            }
        }
        assertTrue(bodies >= 15, "expected to find the controllers' request bodies, found " + bodies);
        assertTrue(unvalidated.isEmpty(), "@RequestBody without @Valid: " + unvalidated);
    }

    private static boolean isHandler(Method m) {
        for (Class<? extends Annotation> a : List.of(PostMapping.class, PutMapping.class, DeleteMapping.class,
                PatchMapping.class, GetMapping.class)) {
            if (m.isAnnotationPresent(a)) return true;
        }
        return false;
    }
}
