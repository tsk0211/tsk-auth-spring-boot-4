# 5. Authorization

Authentication says **who** the caller is. Authorization says **what they may do**. This chapter shows the small,
working core and is honest about what is not built.

## The model in one minute

- A **permission** is `resource:action`, for example `agent:read`. A role may hold `agent:*` for every action.
- A **role** is a named bundle of permissions. Roles are data in the database, not code.
- A **relationship** says "this user has this role on this thing": *Ana is `AGENT_OWNER` on `agent:42`*. A
  relationship on the special global scope applies everywhere. (This is the "who has what on which resource" idea,
  often called ReBAC.)
- The **policy engine** answers "may this user do `agent:read` on `agent:42`?" It collects the user's active
  relationships (global, on that resource, and on its parents if you define a hierarchy), unions the permissions of
  their roles, and decides. **Explicit deny beats allow; no match means deny.** If anything goes wrong, it denies.
- **Optional conditions** (ABAC) can further restrict a granted permission, for example
  `actor.tenantId == resource.tenantId`. They can only restrict, never grant, and you must supply an
  `AttributeSource` bean so the attributes exist. Missing attributes make the condition fail (deny).

Two annotations connect your code to this:

| Annotation | Put it on | Does |
|---|---|---|
| `@AuthResource("agent")` | a class (your entity) | Declares a resource type. Metadata only; it grants nothing. |
| `@Authorize("agent:read", resourceParam = "id")` | a controller or service **method** | Before the method runs, asks the engine. Denied calls never reach your code. |

## The minimum setup that works

This is verified, twice: in the quick-start demo, and in the sample, where
[`AgentController`](../../sample/agent-service/src/main/java/dev/tsk/sample/agent/AgentController.java),
[`AgentService`](../../sample/agent-service/src/main/java/dev/tsk/sample/agent/AgentService.java) and
[`AgentRoles`](../../sample/agent-service/src/main/java/dev/tsk/sample/agent/AgentRoles.java) are the complete,
tested version of the steps below. An owner is allowed, another user is denied, an anonymous caller gets 401.

Requirements: a storage adapter (`auth-adapter-jpa` or `-mongo`), and your own security chain with
`JwtAuthFilter` ([Quick start](02-quick-start.md), step 5). Without an adapter every `@Authorize` check is denied.

### 1. Declare the resource (optional but recommended)

```java
@AuthResource(value = "agent", actions = {"read", "update", "delete"})
public class Agent { ... }          // your entity
```

If you declare `actions`, then only the actions listed in `inheritableActions` can be granted through a parent
resource. Leave both out unless you use a hierarchy.

### 2. Seed your roles at startup

`assign` creates the permission if it does not exist yet, and is safe to run on every start.

```java
@Component
public class AgentRoles implements ApplicationRunner {
    private final RolePermissionPort roles;
    public AgentRoles(RolePermissionPort roles) { this.roles = roles; }

    @Override
    public void run(ApplicationArguments args) {
        roles.assign("AGENT_OWNER",  new Permission("agent", "read"));
        roles.assign("AGENT_OWNER",  new Permission("agent", "update"));
        roles.assign("AGENT_OWNER",  new Permission("agent", "delete"));
        roles.assign("AGENT_VIEWER", new Permission("agent", "read"));
    }
}
```

### 3. Give the creator a grant when the resource is created

**The library does not do this for you.** There is no owner field and no automatic grant. If you skip this step, the
person who created the resource is denied.

```java
@PostMapping("/api/agents/{id}")
String create(@PathVariable String id, Authentication auth) {
    // ... save your agent ...
    relationships.grant(PrincipalRef.user(auth.getName()),   // who
                        ResourceRef.of("agent", id),         // on what
                        "AGENT_OWNER",                       // role
                        auth.getName());                     // granted by
    return "created " + id;
}
```

`relationships` is an injected `RelationshipPort`.

### 4. Guard the endpoints

```java
@GetMapping("/api/agents/{id}")
@Authorize(value = "agent:read", resourceParam = "id")
String read(@PathVariable String id) { ... }
```

`resourceParam` names the **method parameter** holding the resource id. It must match the parameter name
(Spring Boot's Maven parent compiles with `-parameters`; other build setups must enable it).
Without `resourceParam`, the check is for a **global** grant only, which is what you want for admin-style
endpoints: `@Authorize("system:config")`.

### What the caller sees

```
GET /api/agents/1   (as a user with no grant)
403 {"success":false,"code":"ACCESS_DENIED",
     "message":"You do not have permission to perform this action.",
     "permission":"agent:read","requestId":"rqf..."}
```

The reason for the denial is **not** returned (it would reveal whether a resource exists). It is logged on the
server under the same id:

```
[tsk-auth] Access denied requestId=rqf... principal=US... GET /api/agents/1 permission=agent:read reason=NO_ROLE_PERMISSION
```

Reasons you may see: `NO_RELATIONSHIP`, `NO_ROLE_PERMISSION`, `EXPLICIT_DENY`, `ATTRIBUTE_CONDITION_FAILED`,
`API_KEY_SCOPE`, `CONTEXT_UNRESOLVED` (the annotation could not be evaluated, a code mistake, logged as a warning
with the cause), `PORT_ERROR` (a storage or condition failure, logged with the exception), and
`POLICY_ENGINE_NOT_CONFIGURED` (no storage adapter).

A user who is not signed in gets `401`.

### Listing resources

`@Authorize` guards one call. It cannot filter a list. For "show me my agents", do it yourself. The sample's
`AgentService.listVisibleTo` shows the pattern, and asks the policy engine so that denies and roles are respected:

```java
PrincipalRef user = PrincipalRef.user(userId);
if (can(user, "agent:read", null)) {                       // a global agent:read (platform owner, admin): everything
    return agents.findAll();
}
Set<String> ids = new LinkedHashSet<>();
for (Relationship r : relationships.findBySubject(user)) { // the person's grants
    if ("agent".equals(r.resource().resourceType()) && !r.isDeny()) ids.add(r.resource().resourceId());
}
return agents.findAllById(ids).stream()
        .filter(a -> can(user, "agent:read", ResourceRef.of("agent", a.getId())))   // re-check each with the engine
        .toList();

private boolean can(PrincipalRef user, String permission, ResourceRef resource) {   // PolicyEngine is an injectable bean
    var ctx = AuthorizationContext.builder().principal(user).permission(permission);
    if (resource != null) ctx.resource(resource);
    return policyEngine.authorize(ctx.build()).allowed();
}
```

Global grants (for example an administrator's) appear in `findBySubject` too, with resource type `GLOBAL`.
Proven by `AuthorizationIT.Z5` (two users see different lists) and `Z7` (the platform owner sees every agent).

### Sharing with another person

Sharing is just another relationship: `relationships.grant(otherUser, ref, "AGENT_VIEWER", me)`. Because only the
`AGENT_OWNER` role holds `agent:share`, only the owner can share, and a viewer cannot pass an agent on. Sharing again
with a different role replaces the first grant; removing access revokes every grant the person holds on that agent
(`AgentService.share` and `unshare`, `AuthorizationIT.Z3`).

## Managing roles and grants at runtime (step by step)

You do not have to deploy code to create a role or give someone access. A platform administrator does it through the
admin API. This exact sequence is a test in the sample
([`AuthorizationIT.Z8`](../../sample/it/src/test/java/dev/tsk/sample/it/AuthorizationIT.java)), and the sample's UI
Explorer can run each call.

**Before you start:** your application has seeded its permissions (step 2 above) and you are signed in as the platform
owner or an admin. Every call below goes to `/v1/auth/admin/...` with `Authorization: Bearer <token>`.

1. **See what exists.** `GET /v1/auth/admin/metadata` returns `{"roles":[...],"permissions":[...]}`. Your
   `agent:read`, `agent:update` and so on are in `permissions` because the application seeded them.
2. **Create a role from known permissions.**
   ```http
   POST /v1/auth/admin/roles
   {"name":"AGENT_AUDITOR","permissions":["agent:read"]}
   → 200 {"role":"AGENT_AUDITOR","permissions":["agent:read"]}
   ```
   Rules, all enforced: the name is upper-case letters, digits and `_`, starting with a letter (2 to 64 characters,
   `400` otherwise); a name can only be created once (`400 "Role already exists"`); every permission must already exist
   (`400 "Unknown permission"`); `OWNER` cannot be created here (`403`); and you can only put permissions in a role that
   you hold yourself.
3. **Grant the role to a person, on one thing or everywhere.**
   ```http
   POST /v1/auth/admin/users/{userId}/relationships
   {"role":"AGENT_AUDITOR","resourceType":"agent","resourceId":"<the agent's id>"}
   → 200 {"id":"RL…","role":"AGENT_AUDITOR","resourceType":"agent","resourceId":"…"}
   ```
   Leave out `resourceType` and `resourceId` to grant the role on the **global** scope (everywhere). The person can now
   read that agent and nothing else: reading another agent, or updating this one, is still `403`.
4. **Take it away.** `DELETE /v1/auth/admin/users/{userId}/relationships/{relationshipId}` (the id from step 3). The
   next request from that person is denied again.

Limits an administrator runs into, by design: you cannot grant more than you hold, cannot grant to yourself, and
cannot assign `OWNER` (it exists once, created at startup from `bootstrap.owner`).

A **normal user** calling any of these gets `401` or `403`.

## Who may act on whom

Deleting, suspending (and restoring), denying and stripping a global role from a user are done *to someone below you*, so each
needs a **strictly higher** level of access than the target: the actor must be able to do everything the target can (every one of the target's global roles is one the
actor could grant) and have something the target lacks. The consequences:

| Actor | Target | Result |
|---|---|---|
| a Project Manager | another Project Manager (delete, suspend, deny, strip a role) | **refused** (equal access) |
| an ADMIN | another ADMIN | **refused** (equal access) |
| a Project Manager | an ordinary user | allowed (the manager holds everything the user has, and more) |
| an ADMIN | a Project Manager | allowed if the ADMIN holds everything the manager's role confers |
| anyone | someone with different, not greater, access | refused |
| anyone | the OWNER | refused: the OWNER cannot be denied, suspended, deleted or have roles revoked through the API |
| anyone | themselves | refused |

Roles that confer no permissions are ignored when comparing, and a target with no global role that grants anything has no rank
to protect (a project-scoped administrator can still deny or suspend someone with no global standing). A refused attempt answers
`403` ("You cannot <delete|change the status of|deny|revoke a role from> a user whose access is equal to or greater than your own") and
is recorded in the audit trail as `ADMIN_ACTION_DENIED`. The OWNER is protected from all of them.

## Roles that ship

| Role | Permissions |
|---|---|
| `OWNER` | everything seeded. Created once at startup from `bootstrap.owner`. |
| `ADMIN` | everything except `identity:admin-delete`, `system:ownership` and `system:audit-export`. |
| `USER` | `account:read/update/delete-self`, `data:read/write`. Every new account gets it. |
| `VISITOR` | `account:read`, `data:read`. |
| `AUDITOR` | `system:audit`, `system:audit-export`, `identity:user-read`: reads and exports the audit trail, changes nothing. Assigned by the OWNER. |

Admin endpoints (`/v1/auth/admin/...`) let a permitted admin create roles and grant relationships without code.
Creating a role through the API only accepts permissions that already exist, which is why you seed yours (step 2).
Admins cannot grant more than they hold themselves, cannot grant `OWNER`, and cannot grant to themselves.

## Sharing, hierarchy and what is not built

Be realistic about these before you design your app around them:

| You might expect | What is true today |
|---|---|
| "Owner" of a record | Not a concept. You create the grant (step 3) and keep your own owner column if you want one. |
| Share with another user | Works: `relationships.grant(otherUser, resource, "AGENT_VIEWER", me)`. Revoke with `relationships.revoke(relationshipId)`. There is no bulk "revoke everything on this resource". |
| Share with a project, team or workspace | **Not supported.** A relationship has one user as its subject; there is no "all members of X". |
| "Public" or "link" visibility | **Not supported.** |
| Project access implies access to its children | Only if you provide a `ScopeHierarchyPort` bean that returns each resource's parent. The default has no hierarchy, and `@AuthResource(parentType=...)` is only a label. |
| Listing what a user can see | Not provided (see above). |
| Allowing an agent to act on a user's behalf | Not modeled. |

A design for scoped sharing (workspaces, projects, links) is written up in
[`../design/scoped-sharing-design-review.md`](../design/scoped-sharing-design-review.md). It is a proposal under
review, not something you can use.

Until then, do ownership and sharing checks that go beyond one user and one resource in your own code, and use
`@Authorize` for the permission part.

## Things to know

- `@Authorize` works on the class method or on the interface method it implements.
- It must be on a `public` or `protected` method that is not `final` or `static`. A proxy cannot reach any other
  method, so the application refuses to start when it finds `@Authorize` on one. Set
  `tsk.auth.authorize.strict=false` to log a warning instead while you move the annotations.
- It is applied by Spring AOP through a proxy, so a call from another method **in the same class** is still not checked.
- The check runs before `@Transactional` and `@Cacheable` on the same method, so a refused call opens no transaction
  and never gets a cached result. Change the position with `tsk.auth.authorize.order` (default
  `Ordered.HIGHEST_PRECEDENCE + 100`; lower runs earlier).
- API keys: an API-key caller must also hold a scope covering the permission (`*`, `resource:*` or exact), and cannot call
  the account or sessions routes at all. Machine (client-credentials) tokens carry only scopes the client was registered with:
  asking for another scope is refused with `invalid_scope`. Any
  authority starting with `SCOPE_` is treated as a key scope, so an OAuth2 resource-server token with
  `SCOPE_` authorities would be restricted to those scopes.
- The relationship cache (when Redis is used) lasts 30 seconds, so a revoked grant can keep working for up to that long.
- `@AuthResource` classes are found by scanning your application's base package. Set `tsk.auth.resource.base-packages`
  to scan elsewhere.
