package dev.tsk.auth.core.port;

import java.util.Optional;

/** Small settings that admins change while the application runs (an enforcement mode, a payments switch), kept by key. */
public interface RuntimeSettingStore {

    Optional<String> get(String key);

    void put(String key, String value, String actor);
}
