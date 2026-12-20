package dev.tsk.auth.spring.resource;

import dev.tsk.auth.core.authz.resource.AuthResource;
import dev.tsk.auth.core.authz.resource.BuiltInResources;
import dev.tsk.auth.core.authz.resource.TskResourceRegistry;
import dev.tsk.auth.core.authz.resource.ResourceDescriptor;
import dev.tsk.auth.core.authz.resource.ResourceRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfigurationPackages;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class AuthResourceScannerTest {

    @AuthResource("widget")
    static class Widget {
        private String id;
    }

    /** Extends an annotated type without carrying its own annotation — see {@link #subclassOfAnAnnotatedTypeIsNotRegisteredSeparately}. */
    static class PremiumWidget extends Widget {
    }

    @Test
    void scanningPopulatesRegistryBeforeAnyOtherBeanIsInstantiated() {
        DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();
        AutoConfigurationPackages.register(beanFactory, AuthResourceScannerTest.class.getPackageName());

        ResourceRegistry registry = new TskResourceRegistry();
        AuthResourceProperties properties = new AuthResourceProperties();
        AuthResourceScanner scanner = new AuthResourceScanner(registry, properties);

        // postProcessBeanFactory runs as a BeanFactoryPostProcessor, strictly before bean
        // instantiation in a real ApplicationContext refresh -- calling it directly here proves
        // the registry is populated by the time it returns, which is the ordering guarantee
        // any @Authorize-annotated bean depends on.
        scanner.postProcessBeanFactory(beanFactory);

        assertThat(registry.byType("widget")).isPresent();
        assertThat(registry.byType("widget").get().entityClass()).isEqualTo(Widget.class);
        assertThat(registry.byType("widget").get().idFieldName()).isEqualTo("id");
    }

    @AuthResource(value = "gadget", idField = "gid", actions = {"read", "execute"}, parentType = "widget",
            inheritableActions = {"read"}, abacAttributes = {"tenantId"})
    static class Gadget {
        private String gid;
    }

    @Test
    void annotationMetadataReachesTheRegistry() {
        DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();
        AutoConfigurationPackages.register(beanFactory, AuthResourceScannerTest.class.getPackageName());
        ResourceRegistry registry = new TskResourceRegistry();

        new AuthResourceScanner(registry, new AuthResourceProperties()).postProcessBeanFactory(beanFactory);

        ResourceDescriptor gadget = registry.byType("gadget").orElseThrow();
        assertThat(gadget.idFieldName()).isEqualTo("gid");
        assertThat(gadget.actions()).containsExactly("read", "execute");
        assertThat(gadget.parentType()).isEqualTo("widget");
        assertThat(gadget.abacAttributes()).containsExactly("tenantId");
        assertThat(gadget.isActionInheritable("read")).isTrue();
        assertThat(gadget.isActionInheritable("execute")).isFalse();
        // a type that declares no actions still inherits everything
        assertThat(registry.byType("widget").orElseThrow().isActionInheritable("anything")).isTrue();
    }

    @Test
    void explicitBasePackagesOverrideAutoDetection() {
        DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();
        // Deliberately do NOT register AutoConfigurationPackages -- explicit property must still work.
        ResourceRegistry registry = new TskResourceRegistry();
        AuthResourceProperties properties = new AuthResourceProperties();
        properties.setBasePackages(List.of(AuthResourceScannerTest.class.getPackageName()));

        new AuthResourceScanner(registry, properties).postProcessBeanFactory(beanFactory);

        assertThat(registry.byType("widget")).isPresent();
    }

    @Test
    void noBasePackagesResolved_nothingDeclaredButBuiltInsRemain() {
        DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();
        ResourceRegistry registry = new TskResourceRegistry();
        new AuthResourceScanner(registry, new AuthResourceProperties()).postProcessBeanFactory(beanFactory);

        // No app resource types were discovered, but the library's own 'user' type is always there.
        assertThat(registry.all()).extracting(ResourceDescriptor::resourceType)
                .containsExactly(BuiltInResources.USER_TYPE);
    }

    @Test
    void subclassOfAnAnnotatedTypeIsNotRegisteredSeparately() {
        DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();
        AutoConfigurationPackages.register(beanFactory, AuthResourceScannerTest.class.getPackageName());
        ResourceRegistry registry = new TskResourceRegistry();

        new AuthResourceScanner(registry, new AuthResourceProperties()).postProcessBeanFactory(beanFactory);

        // PremiumWidget extends Widget, which is @AuthResource("widget"). It must NOT produce a
        // second registration: @AuthResource is deliberately not @Inherited, so Spring's
        // AnnotationTypeFilter does not traverse superclasses and getAnnotation() on the subclass
        // returns null. One annotated class, one descriptor — subclassing an annotated entity is
        // safe and never doubles it up.
        assertThat(registry.byType("widget")).isPresent();
        assertThat(registry.byType("widget").get().entityClass()).isEqualTo(Widget.class);
        assertThat(registry.all()).extracting(ResourceDescriptor::entityClass)
                .doesNotContain(PremiumWidget.class);
    }

    @Test
    void appDeclaredTypeOverridesTheBuiltInOfTheSameName() {
        ResourceRegistry registry = new TskResourceRegistry();
        assertThat(registry.byType(BuiltInResources.USER_TYPE)).isPresent();

        // An app that annotates its own User entity should get ITS class in the descriptor, so
        // ResourceDescriptor#readId reads the id off the real instance.
        registry.register(new ResourceDescriptor(BuiltInResources.USER_TYPE, AppUser.class, "id"));

        assertThat(registry.byType(BuiltInResources.USER_TYPE).get().entityClass()).isEqualTo(AppUser.class);
        assertThat(registry.all()).extracting(ResourceDescriptor::resourceType)
                .containsOnlyOnce(BuiltInResources.USER_TYPE);
    }

    /** Deliberately NOT annotated — it is registered explicitly above, so it must not also be
     *  swept up by the scans in the other tests in this package. */
    static class AppUser {
        private String id;
    }
}
