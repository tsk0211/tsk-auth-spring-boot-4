package dev.tsk.auth.core.storage;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

class TskStorageSetupExceptionTest {

    @Test
    void carriesDescriptionAndAction() {
        TskStorageSetupException e = new TskStorageSetupException("no url", "set the url");
        assertThat(e).isInstanceOf(IllegalStateException.class).hasMessage("no url");
        assertThat(e.getAction()).isEqualTo("set the url");
    }

    @Test
    void refusesMissingParts() {
        assertThatNullPointerException().isThrownBy(() -> new TskStorageSetupException(null, "a"));
        assertThatNullPointerException().isThrownBy(() -> new TskStorageSetupException("d", null));
    }
}
