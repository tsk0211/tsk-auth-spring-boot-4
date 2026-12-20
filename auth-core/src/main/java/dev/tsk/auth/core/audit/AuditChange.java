package dev.tsk.auth.core.audit;

/** One field that changed: what it was and what it became. Either side is {@code null} when there was no value. */
public record AuditChange(String field, String from, String to) {}
