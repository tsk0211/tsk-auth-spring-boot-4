package dev.tsk.auth.core.model;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.function.Supplier;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** Every stored model keeps each value it is given, so the adapters can map them field by field. */
class StoredModelsTest {

    static Stream<Supplier<Object>> models() {
        return Stream.of(SubscriptionInfo::new, BaseUser::new, AuthSessionModel::new, AuthState::new,
                EmailVerificationToken::new, SubscriptionPlan::new, ApiKey::new, EmailTemplateRecord::new,
                UserCredential::new, SigningKey::new, AuthNotification::new, GeoLocation::new, OAuth2Client::new,
                NotificationPreference::new, Factor::new);
    }

    @ParameterizedTest
    @MethodSource("models")
    void eachPropertyIsReadBackAsItWasSet(Supplier<Object> model) throws Exception {
        assertThat(BeanProperties.assertEachSetterIsReadBack(model.get())).isNotEmpty();
    }
}
