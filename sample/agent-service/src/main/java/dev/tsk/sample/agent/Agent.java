package dev.tsk.sample.agent;

import dev.tsk.auth.core.authz.resource.AuthResource;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

/**
 * The protected resource of this sample.
 *
 * <p>{@link AuthResource} declares {@code "agent"} as a resource type. It grants nothing by itself; it only tells
 * the engine and the discovery endpoint that this type exists. Permissions look like {@code agent:read} and are
 * given to people through roles and relationships (see {@link AgentRoles} and {@link AgentService}).
 *
 * <p>The library does not store who owns an agent. This class keeps its own {@code ownerId} for display, and the
 * service creates the owner's grant when an agent is created.
 */
@Entity
@Table(name = "agents")
@AuthResource(value = "agent", actions = {"read", "update", "delete", "share"})
public class Agent {

    @Id
    @Column(length = 100)
    private String id;

    @Column(nullable = false, length = 80)
    private String name;

    @Column(columnDefinition = "text")
    private String prompt;

    @Column(name = "owner_id", nullable = false, length = 100)
    private String ownerId;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected Agent() {
    }

    public Agent(String id, String name, String prompt, String ownerId) {
        this.id = id;
        this.name = name;
        this.prompt = prompt;
        this.ownerId = ownerId;
        this.createdAt = Instant.now();
        this.updatedAt = this.createdAt;
    }

    public void update(String name, String prompt) {
        if (name != null) {
            this.name = name;
        }
        if (prompt != null) {
            this.prompt = prompt;
        }
        this.updatedAt = Instant.now();
    }

    public String getId() { return id; }
    public String getName() { return name; }
    public String getPrompt() { return prompt; }
    public String getOwnerId() { return ownerId; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
