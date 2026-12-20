package dev.tsk.auth.autoconfigure.controller;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;

import java.util.Map;

/**
 * The JSON Web Key Set at {@code /.well-known/jwks.json}. Any service (gateway, microservice) can fetch it once, cache it,
 * and validate tokens independently without calling the auth service. It lists every active and retiring RSA public key
 * for ACCESS and REFRESH; COOKIE (AES) keys are symmetric and never published.
 *
 * Deliberately <b>not</b> a {@code TskAuthApi}: the path is fixed by the standard (RFC 8615) and unversioned, so the API base
 * path does not apply to it.
 */
@RequestMapping("/.well-known")
public interface JwksApi {

    @GetMapping(value = "/jwks.json", produces = MediaType.APPLICATION_JSON_VALUE)
    Map<String, Object> jwks();
}
