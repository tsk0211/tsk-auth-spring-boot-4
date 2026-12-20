package dev.tsk.auth.core.api;

/**
 * Marks an HTTP API interface (or controller) whose paths are mounted under the configurable base path
 * {@code tsk.auth.api.base-path} (see {@link ApiPaths}). Its mappings are written relative to that base:
 * {@code @RequestMapping("/accounts/{id}")} is served at {@code {base}/accounts/{id}}.
 *
 * <p>The prefix is applied to whatever bean implements the interface, so an app that replaces a default
 * controller by implementing the interface itself is mounted in the same place without repeating the base.
 * Standards-defined paths ({@code /oauth/token}, {@code /.well-known/*}) do not implement this marker and
 * keep their fixed, unversioned paths.
 */
public interface TskAuthApi {
}
