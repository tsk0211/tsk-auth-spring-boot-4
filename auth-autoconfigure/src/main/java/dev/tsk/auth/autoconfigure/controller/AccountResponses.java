package dev.tsk.auth.autoconfigure.controller;

import java.util.Map;

/** The error body the account controllers answer with. */
final class AccountResponses {

    private AccountResponses() {}

    static Map<String, Object> errorBody(String msg) {
        return Map.of("success", false, "message", msg);
    }
}
