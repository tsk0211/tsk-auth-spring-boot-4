package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.core.api.ApiPaths;
import dev.tsk.auth.core.api.TskAuthApi;
import org.springframework.web.method.HandlerTypePredicate;
import org.springframework.web.servlet.config.annotation.PathMatchConfigurer;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Mounts every {@link TskAuthApi} bean under {@code tsk.auth.api.base-path}. Deliberately takes only the
 * resolved paths: a {@code WebMvcConfigurer} is created early by Spring Boot, and one that pulled in other
 * beans would drag them into that early phase.
 */
public class ApiPathPrefixConfigurer implements WebMvcConfigurer {

    private final ApiPaths paths;

    public ApiPathPrefixConfigurer(ApiPaths paths) {
        this.paths = paths;
    }

    @Override
    public void configurePathMatch(PathMatchConfigurer configurer) {
        if (!paths.base().isEmpty()) {
            configurer.addPathPrefix(paths.base(), HandlerTypePredicate.forAssignableType(TskAuthApi.class));
        }
    }
}
