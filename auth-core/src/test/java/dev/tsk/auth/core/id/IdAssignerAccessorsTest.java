package dev.tsk.auth.core.id;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Ids declared on a getter, and getters that cannot be written back. */
class IdAssignerAccessorsTest {

    public static class ByGetter {
        private String id;
        @GeneratedId(prefix = "BG", letters = IdCase.UPPER)
        public String getId() { return id; }
        public void setId(String id) { this.id = id; }
    }

    public static class ByIsGetter {
        private String code = " ";
        @GeneratedId(prefix = "IS", letters = IdCase.UPPER)
        public String isCode() { return code; }
        public void setCode(String code) { this.code = code; }
    }

    public static class NoSetter {
        @GeneratedId(prefix = "NS", letters = IdCase.UPPER)
        public String getId() { return null; }
    }

    public static class Throwing {
        @GeneratedId(prefix = "TH", letters = IdCase.UPPER)
        public String getId() { throw new IllegalStateException("boom"); }
        public void setId(String id) { }
    }

    @Test
    void anIdOnAGetterIsWrittenThroughItsSetter() {
        IdAssigner ids = IdAssigner.withDefaults();
        assertThat(ids.generator()).isInstanceOf(TskIdGenerator.class);
        assertThat(ids.assign(new ByGetter()).getId()).startsWith("BG");
        assertThat(ids.assign(new ByIsGetter()).isCode()).as("blank counts as missing").startsWith("IS");
        ByGetter kept = new ByGetter();
        kept.setId("BGKEEP");
        assertThat(ids.assign(kept).getId()).isEqualTo("BGKEEP");
    }

    @Test
    void aGetterWithoutSetterOrThatFailsIsReported() {
        IdAssigner ids = IdAssigner.withDefaults();
        assertThatThrownBy(() -> ids.assign(new NoSetter())).hasMessageContaining("needs a matching setId");
        assertThatThrownBy(() -> ids.assign(new Throwing())).hasMessageContaining("cannot read id");
    }
}
