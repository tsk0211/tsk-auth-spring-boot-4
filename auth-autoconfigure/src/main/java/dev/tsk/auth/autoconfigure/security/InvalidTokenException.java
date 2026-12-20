package dev.tsk.auth.autoconfigure.security;

import org.springframework.security.core.AuthenticationException;

/** Thrown by {@link JwtAuthFilter} when a Bearer token is expired, tampered, or malformed. */
public class InvalidTokenException extends AuthenticationException {
    public InvalidTokenException(String message, Throwable cause) {
        super(message, cause);
    }
}
