package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.BaseUser;

/**
 * Called by {@code RegistrationService} immediately after a new user is persisted.
 *
 * <p>Use this port to implement app-level post-registration logic without modifying
 * tsk-auth internals — for example:
 * <ul>
 *   <li>Assign a default role (e.g. {@code VISITOR}) so the user's first token
 *       already carries the right permissions (supports Mode 1 and Mode 2).</li>
 *   <li>Send a welcome email.</li>
 *   <li>Create a tenant record in a multi-tenant system.</li>
 * </ul>
 *
 * <p>The hook runs inside the same transaction as the registration. Any exception
 * thrown here rolls back the user row — treat it as a validation gate, not a
 * fire-and-forget side-effect.
 *
 * <p>The default no-op implementation is registered by {@code AuthAutoConfiguration}
 * via {@code @ConditionalOnMissingBean}. Override by providing your own {@code @Bean}:
 *
 * <pre>
 * {@literal @}Bean
 * public PostRegistrationHook postRegistrationHook(UserStore userStore) {
 *     return user -> {
 *         userStore.findById(user.getId()).ifPresent(u -> {
 *             MyUser mu = (MyUser) u;
 *             mu.setRolesFromEnum(List.of(Role.VISITOR));
 *             userStore.save(mu);
 *         });
 *     };
 * }
 * </pre>
 */
@FunctionalInterface
public interface PostRegistrationHook {

    /**
     * Invoked after the new user has been saved and their password credential stored.
     *
     * @param user the newly persisted user (an instance of the application's own user class, see {@code UserType})
     */
    void onRegistered(BaseUser user);
}
