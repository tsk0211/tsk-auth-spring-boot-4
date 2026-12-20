package dev.tsk.auth.autoconfigure.controller;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.core.type.filter.AnnotationTypeFilter;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Architecture guard for the integration contract documented on {@code AuthSecurityAutoConfiguration}:
 * every controller this module ships must be mounted under a path that module's {@code securityMatcher}
 * actually covers.
 *
 * This is not a style rule. {@code JwtAuthFilter} is added in-chain by that autoconfiguration, not
 * registered as a global servlet filter — so a controller mounted outside the matcher never sees it
 * and runs with an empty SecurityContext. Anything gated by {@code @Authorize} there denies every
 * call (fail-closed but unusable), and anything NOT gated by {@code @Authorize} is reachable with no
 * authentication at all unless the consuming app happens to have written a chain that covers it.
 * Both failure modes have already happened once each in this package, which is why this test exists.
 */
class ControllerPathContractTest {

    /**
     * Kept in sync with securityMatcher(...) in AuthSecurityAutoConfiguration, as base paths with
     * no trailing slash — Spring's {@code /v1/auth/**} matches both {@code /v1/auth} and {@code /v1/auth/x},
     * so a controller mapped to exactly {@code /v1/auth} is inside the chain (see {@link #isCovered}).
     */
    private static final List<String> COVERED_BASES = List.of(
            "/v1/auth",
            "/.well-known",
            "/oauth/token",
            "/login/oauth2",
            "/oauth2");

    private static boolean isCovered(String path) {
        return COVERED_BASES.stream().anyMatch(base -> path.equals(base) || path.startsWith(base + "/"));
    }

    @Test
    void everyControllerIsMountedUnderAPathTheSecurityChainCovers() {
        List<String> violations = new ArrayList<>();

        for (Class<?> controller : controllersInThisModule()) {
            RequestMapping mapping =
                    AnnotatedElementUtils.findMergedAnnotation(controller, RequestMapping.class);
            String[] paths = mapping == null ? new String[0] : mapping.path();

            if (paths.length == 0) {
                violations.add(controller.getSimpleName()
                        + " has no class-level @RequestMapping path — cannot verify it is inside the chain");
                continue;
            }
            // A TskAuthApi's mappings are relative: it is served under the base path, which the matcher covers.
            boolean mounted = dev.tsk.auth.core.api.TskAuthApi.class.isAssignableFrom(controller);
            for (String relative : paths) {
                String path = mounted ? dev.tsk.auth.core.api.ApiPaths.defaults().path(relative) : relative;
                if (!isCovered(path)) {
                    violations.add(controller.getSimpleName() + " is mapped to '" + path
                            + "', which no securityMatcher pattern covers");
                }
            }
        }

        assertThat(violations)
                .as("controllers outside AuthSecurityAutoConfiguration's securityMatcher — "
                        + "these never see JwtAuthFilter; mount them under /v1/auth/ instead")
                .isEmpty();
    }

    @Test
    void scannerActuallyFindsTheControllers_soAnEmptyPassIsNotAFalseNegative() {
        // Guards the guard: if the scan silently returned nothing, the test above would pass
        // vacuously and stop protecting anything.
        assertThat(controllersInThisModule())
                .hasSizeGreaterThanOrEqualTo(8)
                .contains(TskSigningKeyAdminController.class, TskPolicyAdminController.class,
                        TskResourceDiscoveryController.class, TskAdminUserController.class);
    }

    private static Set<Class<?>> controllersInThisModule() {
        var provider = new ClassPathScanningCandidateComponentProvider(false);
        provider.addIncludeFilter(new AnnotationTypeFilter(RestController.class));

        Set<Class<?>> found = new java.util.LinkedHashSet<>();
        for (BeanDefinition def : provider.findCandidateComponents("dev.tsk.auth.autoconfigure.controller")) {
            try {
                found.add(Class.forName(def.getBeanClassName()));
            } catch (ClassNotFoundException e) {
                throw new IllegalStateException("Scanned class not loadable: " + def.getBeanClassName(), e);
            }
        }
        return found;
    }
}
