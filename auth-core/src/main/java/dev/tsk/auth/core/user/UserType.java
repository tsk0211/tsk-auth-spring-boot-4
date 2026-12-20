package dev.tsk.auth.core.user;

import dev.tsk.auth.core.model.BaseUser;

import java.lang.reflect.Constructor;
import java.lang.reflect.Modifier;

/**
 * The class this application uses for its users: tsk-auth's own default, or the application's own class that extends the
 * adapter's base user and adds fields ({@code class MyUser extends JpaBaseUser { String companyName; ... }}).
 *
 * <p>The persistence adapter finds the class by itself (JPA from its entity metamodel, Mongo from its mapping context),
 * so a developer only has to <i>write</i> the class: there is no class-name setting and no factory to register. When
 * more than one candidate exists, {@code tsk.auth.user.type} names the one to use.
 *
 * <p>{@link #newUser()} makes an empty instance through the class's no-argument constructor, which JPA requires of an
 * entity anyway (it may be {@code protected}).
 */
public class UserType {

    private final Class<? extends BaseUser> type;
    private final Constructor<? extends BaseUser> constructor;

    /**
     * @throws IllegalStateException if the class is abstract or has no no-argument constructor
     */
    public UserType(Class<? extends BaseUser> type) {
        if (Modifier.isAbstract(type.getModifiers())) {
            throw new IllegalStateException("[tsk-auth] The user class " + type.getName() + " is abstract; it must be a concrete class.");
        }
        try {
            this.constructor = type.getDeclaredConstructor();
            this.constructor.setAccessible(true);
        } catch (NoSuchMethodException e) {
            throw new IllegalStateException("[tsk-auth] The user class " + type.getName()
                    + " needs a no-argument constructor (public or protected, as JPA and Mongo require anyway).", e);
        }
        this.type = type;
    }

    public Class<? extends BaseUser> type() {
        return type;
    }

    /** A new, empty user of the application's class. */
    public BaseUser newUser() {
        try {
            return constructor.newInstance();
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("[tsk-auth] Could not create a " + type.getName() + ": " + e.getMessage(), e);
        }
    }
}
