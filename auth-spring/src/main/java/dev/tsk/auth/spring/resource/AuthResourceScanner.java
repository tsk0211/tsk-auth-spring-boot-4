package dev.tsk.auth.spring.resource;

import dev.tsk.auth.core.authz.resource.AuthResource;
import dev.tsk.auth.core.authz.resource.ResourceDescriptor;
import dev.tsk.auth.core.authz.resource.ResourceRegistry;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfigurationPackages;
import org.springframework.core.type.filter.AnnotationTypeFilter;
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider;

import java.util.List;
import java.util.Set;

/**
 * Discovers {@code @AuthResource}-annotated types at startup and registers a
 * {@link ResourceDescriptor} for each into the {@link ResourceRegistry} bean — the library ships
 * zero default application resources, so this is the only way any resource type becomes known to
 * the engine.
 *
 * Runs as a {@link BeanFactoryPostProcessor}, i.e. before any bean (including any
 * {@code @Authorize}-annotated controller) is instantiated, so the registry is guaranteed fully
 * populated before the first authorization check can possibly run — this ordering comes from
 * Spring's own BeanFactoryPostProcessor lifecycle guarantee, not a manual {@code @Order}.
 */
public class AuthResourceScanner implements BeanFactoryPostProcessor {

    private final ResourceRegistry registry;
    private final AuthResourceProperties properties;

    public AuthResourceScanner(ResourceRegistry registry, AuthResourceProperties properties) {
        this.registry = registry;
        this.properties = properties;
    }

    @Override
    public void postProcessBeanFactory(ConfigurableListableBeanFactory beanFactory) throws BeansException {
        List<String> basePackages = properties.getBasePackages();
        if (basePackages == null || basePackages.isEmpty()) {
            basePackages = AutoConfigurationPackages.has(beanFactory)
                    ? AutoConfigurationPackages.get(beanFactory)
                    : List.of();
        }
        if (basePackages.isEmpty()) {
            return;
        }

        ClassPathScanningCandidateComponentProvider scanner =
                new ClassPathScanningCandidateComponentProvider(false);
        scanner.addIncludeFilter(new AnnotationTypeFilter(AuthResource.class));

        for (String basePackage : basePackages) {
            for (var candidate : scanner.findCandidateComponents(basePackage)) {
                try {
                    Class<?> type = Class.forName(candidate.getBeanClassName());
                    AuthResource annotation = type.getAnnotation(AuthResource.class);
                    if (annotation == null) {
                        continue; // interfaces/abstract matches without a directly-present annotation
                    }
                    registry.register(new ResourceDescriptor(
                            annotation.value(), type, annotation.idField(),
                            List.of(annotation.actions()), annotation.parentType(),
                            Set.of(annotation.inheritableActions()), List.of(annotation.abacAttributes())));
                } catch (ClassNotFoundException e) {
                    throw new IllegalStateException(
                            "Could not load @AuthResource-annotated class: " + candidate.getBeanClassName(), e);
                }
            }
        }
    }
}
