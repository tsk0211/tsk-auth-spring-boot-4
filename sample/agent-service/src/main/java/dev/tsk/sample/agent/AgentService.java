package dev.tsk.sample.agent;

import dev.tsk.auth.core.authz.engine.AuthorizationContext;
import dev.tsk.auth.core.authz.engine.PolicyEngine;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * The application's own logic around the library's building blocks.
 *
 * <p>Three things the library deliberately leaves to the application, and where they happen here:
 * <ol>
 *   <li><b>Granting the creator access.</b> The library never does this. See {@link #create}.</li>
 *   <li><b>Listing what a person may see.</b> {@code @Authorize} guards one call; it cannot filter a list. See
 *       {@link #listVisibleTo}.</li>
 *   <li><b>Sharing.</b> Sharing is just another relationship row: (user, role, agent). See {@link #share}.</li>
 * </ol>
 */
@Service
public class AgentService {

    static final String TYPE = "agent";

    private final AgentRepository agents;
    private final RelationshipPort relationships;
    private final PolicyEngine policyEngine;

    public AgentService(AgentRepository agents, RelationshipPort relationships, PolicyEngine policyEngine) {
        this.agents = agents;
        this.relationships = relationships;
        this.policyEngine = policyEngine;
    }

    /** Saves the agent and makes the creator its owner. Both happen in one transaction. */
    @Transactional
    public Agent create(String userId, String name, String prompt) {
        Agent agent = agents.save(new Agent(UUID.randomUUID().toString(), name, prompt, userId));
        relationships.grant(PrincipalRef.user(userId), ref(agent.getId()), AgentRoles.OWNER, userId);
        return agent;
    }

    /**
     * Everything the caller may read. A caller with a global {@code agent:read} (the platform owner or an admin)
     * sees every agent; everyone else sees the agents they hold a relationship on, each re-checked by the engine so
     * an explicit deny or a role without {@code agent:read} is respected.
     */
    @Transactional(readOnly = true)
    public List<Agent> listVisibleTo(String userId) {
        PrincipalRef user = PrincipalRef.user(userId);
        if (can(user, "agent:read", null)) {
            return agents.findAll();
        }
        Set<String> candidateIds = new LinkedHashSet<>();
        for (Relationship r : relationships.findBySubject(user)) {
            if (TYPE.equals(r.resource().resourceType()) && !r.isDeny()) {
                candidateIds.add(r.resource().resourceId());
            }
        }
        List<Agent> visible = new ArrayList<>();
        for (Agent agent : agents.findAllById(candidateIds)) {
            if (can(user, "agent:read", ref(agent.getId()))) {
                visible.add(agent);
            }
        }
        return visible;
    }

    @Transactional(readOnly = true)
    public Agent get(String id) {
        return agents.findById(id).orElseThrow(() -> new AgentNotFoundException(id));
    }

    @Transactional
    public Agent update(String id, String name, String prompt) {
        Agent agent = get(id);
        agent.update(name, prompt);
        return agent;
    }

    /** Deletes the agent and every relationship on it, so no stale grant outlives the data. */
    @Transactional
    public void delete(String id) {
        Agent agent = get(id);
        for (String role : new String[] {AgentRoles.OWNER, AgentRoles.EDITOR, AgentRoles.VIEWER}) {
            for (Relationship r : relationships.findByResourceAndRole(ref(id), role)) {
                relationships.revoke(r.id());
            }
        }
        agents.delete(agent);
    }

    /**
     * Gives another person a role on this agent. Only a holder of {@code agent:share} gets here (the controller
     * checks), and only the owner role contains that permission, so a viewer cannot pass the agent on.
     * Sharing again with a different role replaces the previous grant.
     */
    @Transactional
    public Share share(String agentId, String callerId, String targetUserId, String role) {
        if (!AgentRoles.VIEWER.equals(role) && !AgentRoles.EDITOR.equals(role)) {
            throw new BadRequestException("role must be " + AgentRoles.VIEWER + " or " + AgentRoles.EDITOR);
        }
        if (targetUserId.equals(callerId)) {
            throw new BadRequestException("you already have access to your own agent");
        }
        Agent agent = get(agentId);
        if (targetUserId.equals(agent.getOwnerId())) {
            throw new BadRequestException("that user owns this agent");
        }
        PrincipalRef target = PrincipalRef.user(targetUserId);
        for (Relationship existing : relationships.findBySubjectAndResource(target, ref(agentId))) {
            if (existing.role().equals(role) && !existing.isDeny()) {
                return new Share(targetUserId, role, false);
            }
            relationships.revoke(existing.id());
        }
        relationships.grant(target, ref(agentId), role, callerId);
        return new Share(targetUserId, role, true);
    }

    /** Removes every grant the person holds on this agent. The owner cannot be removed. */
    @Transactional
    public int unshare(String agentId, String targetUserId) {
        Agent agent = get(agentId);
        if (targetUserId.equals(agent.getOwnerId())) {
            throw new BadRequestException("the owner cannot be removed from their own agent");
        }
        int removed = 0;
        for (Relationship existing : relationships.findBySubjectAndResource(PrincipalRef.user(targetUserId), ref(agentId))) {
            relationships.revoke(existing.id());
            removed++;
        }
        return removed;
    }

    /** Who holds which role on the agent. */
    @Transactional(readOnly = true)
    public List<AccessEntry> access(String agentId) {
        get(agentId);
        List<AccessEntry> entries = new ArrayList<>();
        for (String role : new String[] {AgentRoles.OWNER, AgentRoles.EDITOR, AgentRoles.VIEWER}) {
            for (Relationship r : relationships.findByResourceAndRole(ref(agentId), role)) {
                entries.add(new AccessEntry(r.subject().principalId(), role, r.grantedBy(), r.grantedAt()));
            }
        }
        return entries;
    }

    /** Asks the policy engine directly. This is what {@code @Authorize} does for you on a controller method. */
    private boolean can(PrincipalRef user, String permission, ResourceRef resource) {
        AuthorizationContext.Builder ctx = AuthorizationContext.builder().principal(user).permission(permission);
        if (resource != null) {
            ctx.resource(resource);
        }
        return policyEngine.authorize(ctx.build()).allowed();
    }

    private static ResourceRef ref(String agentId) {
        return ResourceRef.of(TYPE, agentId);
    }

    public record Share(String userId, String role, boolean changed) { }

    public record AccessEntry(String userId, String role, String grantedBy, Instant grantedAt) { }

    public static class AgentNotFoundException extends RuntimeException {
        public AgentNotFoundException(String id) {
            super("Agent not found: " + id);
        }
    }

    public static class BadRequestException extends RuntimeException {
        public BadRequestException(String message) {
            super(message);
        }
    }
}
