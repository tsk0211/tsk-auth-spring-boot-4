package dev.tsk.auth.events;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

/** The JSON settings every broker uses for events. */
public final class TskEventJson {

    private static final String JAVA_TIME_MODULE = "jackson-datatype-jsr310";

    private TskEventJson() {
    }

    /**
     * A copy of the application's mapper that writes java.time types as ISO strings. A copy, so the application's own
     * mapper keeps the settings it has.
     */
    public static ObjectMapper forEvents(ObjectMapper applicationMapper) {
        ObjectMapper mapper = applicationMapper == null ? new ObjectMapper() : applicationMapper.copy();
        if (!mapper.getRegisteredModuleIds().contains(JAVA_TIME_MODULE)) {
            mapper.registerModule(new JavaTimeModule());
        }
        return mapper.disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
    }
}
