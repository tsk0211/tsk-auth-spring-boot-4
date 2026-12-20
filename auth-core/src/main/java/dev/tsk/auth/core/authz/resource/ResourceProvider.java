package dev.tsk.auth.core.authz.resource;

import java.util.List;

/**
 * Looks up resource instances of one type for the Resource Discovery API
 * ({@code GET /auth/authorization/resources?type=&search=}) — one implementation per resource type,
 * registered alongside its {@link ResourceDescriptor} rather than hardcoded into the
 * authorization engine, so adding a new resource type never requires touching engine code.
 *
 * A provider only answers "what resources of my type exist / match this search" — it is not
 * responsible for authorizing the caller to see them. The discovery endpoint filters results
 * against what the caller could administer after calling this.
 */
public interface ResourceProvider {

    /** The resource type this provider answers for (matches {@link ResourceDescriptor#resourceType()}). */
    String resourceType();

    /**
     * Resources of this type matching {@code search} (implementation-defined — typically a
     * case-insensitive substring match on name/label; blank returns an implementation-bounded
     * default page rather than the entire table).
     */
    List<DiscoveredResource> search(String search);

    /** A minimal, UI-facing description of one resource instance. */
    record DiscoveredResource(String id, String label) {}
}
