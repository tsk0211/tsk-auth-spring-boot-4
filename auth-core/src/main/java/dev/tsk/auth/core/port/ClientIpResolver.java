package dev.tsk.auth.core.port;

import java.util.List;
import java.util.function.Function;

/**
 * Works out the address of the client behind a request, honouring the reverse-proxy settings
 * ({@code tsk.auth.client-ip.*}). Servlet-free so modules that cannot depend on the web layer can still use it.
 */
public interface ClientIpResolver {

    /**
     * @param remoteAddr   the address of the direct connection
     * @param headerValues the values of a request header by name (empty when absent); a header sent on several lines
     *                     yields several values
     */
    String resolve(String remoteAddr, Function<String, List<String>> headerValues);
}
