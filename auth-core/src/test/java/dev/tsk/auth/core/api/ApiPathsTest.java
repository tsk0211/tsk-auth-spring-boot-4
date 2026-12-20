package dev.tsk.auth.core.api;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ApiPathsTest {

    @Test
    void acceptsAbsolutePathsAndRoot() {
        assertThat(ApiPaths.of("/v1/auth").base()).isEqualTo("/v1/auth");
        assertThat(ApiPaths.of(" /api ").base()).isEqualTo("/api");
        assertThat(ApiPaths.of("/").base()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"v1/auth", "/v1/auth/", "/v1 auth", "/v1\tauth", "/v1?x", "/v1#x", "/v1/{id}", "/v1/*",
            "/v1/../x"})
    void rejectsPathsThatWouldMisMount(String configured) {
        assertThatThrownBy(() -> ApiPaths.of(configured)).isInstanceOf(IllegalArgumentException.class);
    }
}
