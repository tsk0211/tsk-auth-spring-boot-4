# tsk-auth guide

This page gets you from an empty Spring Boot project to a working, protected API, then explains the annotations and
the YAML you will use every day. Each section links to a deeper page in [`docs/guide/`](docs/guide/README.md).

Repository: [tsk-auth-spring-boot-4](https://github.com/tsk0211/tsk-auth-spring-boot-4) (tsk-auth 2.x, Spring Boot 4.2).

**Contents**
1. [Quick start](#1-quick-start)
2. [How to authenticate](#2-how-to-authenticate)
3. [How to authorize](#3-how-to-authorize)
4. [The annotations](#4-the-annotations)
5. [Setting up application.yml](#5-setting-up-applicationyml)
6. [How it is built](#6-how-it-is-built)
7. [Where to go next](#7-where-to-go-next)

---

## 1. Quick start

You need JDK 21, Maven 3.9+, Docker (for PostgreSQL) and `curl`.

**Get the library** into your local Maven cache:

```bash
git clone https://github.com/tsk0211/tsk-auth-spring-boot-4.git
cd tsk-auth-spring-boot-4 && mvn clean install -DskipTests
```

**Create a project** at <https://start.spring.io> (Maven, Java 21, Spring Boot 4.2.x, with Spring Web and Spring
Security) and add:

```xml
<!-- the one dependency that wires everything -->
<dependency>
  <groupId>store.kulkarni.tsk</groupId>
  <artifactId>auth-spring-boot-starter</artifactId>
  <version>2.0.0</version>
</dependency>
<!-- where users and sessions are stored (use auth-adapter-mongo for MongoDB) -->
<dependency>
  <groupId>store.kulkarni.tsk</groupId>
  <artifactId>auth-adapter-jpa</artifactId>
  <version>2.0.0</version>
</dependency>
<!-- password and PIN login -->
<dependency>
  <groupId>store.kulkarni.tsk</groupId>
  <artifactId>auth-provider-credential</artifactId>
  <version>2.0.0</version>
</dependency>
```

```xml
<!-- storage plumbing for the JPA adapter -->
<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId></dependency>
<dependency><groupId>org.flywaydb</groupId><artifactId>flyway-core</artifactId></dependency>
<dependency><groupId>org.flywaydb</groupId><artifactId>flyway-database-postgresql</artifactId></dependency>
<dependency><groupId>org.postgresql</groupId><artifactId>postgresql</artifactId><scope>runtime</scope></dependency>
```

Do not skip Flyway: the adapter creates its own tables with it. H2 does not work (the schema uses PostgreSQL types).

**Start PostgreSQL:**

```bash
docker run -d --rm --name qs-pg -e POSTGRES_PASSWORD=demo -e POSTGRES_DB=demo -p 5432:5432 postgres:17
```

**Configure** `src/main/resources/application.yml`:

```yaml
spring:
  datasource:
    url: jdbc:postgresql://localhost:5432/demo
    username: postgres
    password: demo
  jpa:
    hibernate:
      ddl-auto: none                 # Flyway owns the auth tables

tsk:
  auth:
    jwt:
      master-secret: ${TSK_MASTER_SECRET}   # encrypts signing keys at rest; keep it stable
    providers:
      credential:
        enabled: true
    bootstrap:
      owner:                         # the first administrator, created at startup
        email: owner@mydomain.test
        password: ${OWNER_PASSWORD}
    cookie:
      secure: false                  # local http only; keep the default (true) in production
    registration:
      allow-reserved-email-domains: true   # lets you test with @example.com
```

```bash
export TSK_MASTER_SECRET=$(openssl rand -base64 32)
export OWNER_PASSWORD='change-me-please-123'
```

**Protect your own routes.** The library's security chain only covers its own paths (`/v1/auth/**`,
`/.well-known/**`, the OAuth paths). Your routes need your own chain, and it must include `JwtAuthFilter`:

```java
@Configuration
public class SecurityConfig {
    @Bean
    @Order(20)   // the library's own chain is order 10 and matches only its paths
    SecurityFilterChain appChain(HttpSecurity http, JwtAuthFilter jwtAuthFilter) throws Exception {
        return http
            .csrf(AbstractHttpConfigurer::disable)
            .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/public/**").permitAll()
                .anyRequest().authenticated())
            .exceptionHandling(e -> e.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
            .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class)
            .build();
    }
}
```

Run it with `mvn spring-boot:run`. Every step with `curl`, and what to do when something fails, is in the full
[Quick start](docs/guide/02-quick-start.md).

---

## 2. How to authenticate

All endpoints live under `/v1/auth` (change it with `tsk.auth.api.base-path`). A password login takes two calls, so
the same flow can ask for a second factor:

```bash
# 1. sign up
curl -X POST localhost:8080/v1/auth/accounts -H 'Content-Type: application/json' \
  -d '{"email":"ana@example.com","password":"long-password-1"}'                     # 201

# 2. start a login: returns a login id ("ls...")
curl -X POST localhost:8080/v1/auth/sessions -H 'Content-Type: application/json' \
  -d '{"identifier":"ana@example.com"}'

# 3. submit the password for that login (cookies are saved)
curl -c cookies.txt -X POST localhost:8080/v1/auth/sessions/<LOGIN_ID>/factors \
  -H 'Content-Type: application/json' -d '{"value":"long-password-1"}'
# 201 {"status":"active","accessToken":"...","sessionId":"SE...",...}
# cookies: _rf (HttpOnly refresh token), _sid (session id), XSRF-TOKEN

# 4. call your API
curl localhost:8080/api/hello -H "Authorization: Bearer <ACCESS_TOKEN>"

# 5. new access token from the refresh cookie (CSRF header required)
curl -b cookies.txt -X POST localhost:8080/v1/auth/sessions/<SESSION_ID>/tokens \
  -H 'X-XSRF-TOKEN: <value of the XSRF-TOKEN cookie>'

# 6. log out this device
curl -X DELETE localhost:8080/v1/auth/sessions/<SESSION_ID> -H "Authorization: Bearer <ACCESS_TOKEN>"
```

If the user has a second factor, step 3 answers `200` with `"status":"mfa"` and the factors on offer; submit the
code to the same path with the factor type and id.

| What | Endpoint |
|---|---|
| Sign up | `POST /accounts` |
| Start a login, submit a factor | `POST /sessions`, `POST /sessions/{loginId}/factors` |
| Refresh, list or end sessions | `POST /sessions/{sessionId}/tokens`, `GET`/`DELETE /sessions`, `DELETE /sessions/{sessionId}` |
| Second factors | `GET`/`POST`/`PATCH`/`DELETE /accounts/{id}/factors` |
| Forgot password | `POST /recoveries`, `/recoveries/validations`, `/recoveries/confirmations` |
| Email verification | `POST /verifications`, `/verifications/confirmations` |
| Unlock a locked account | `POST /account-unlocks`, `/account-unlocks/confirmations` |
| Which login methods are on | `GET /providers` |
| Public keys for token checks | `GET /.well-known/jwks.json` (at the root) |

In your own code, `Authentication.getName()` is the user's id and the authorities hold `ROLE_<role>` entries.

Points to remember:
- The access token lives 5 minutes by default (`tsk.auth.jwt.access-expiry-ms`). Logout ends the session, not a
  token already issued.
- Five failed sign-ins from one address lock that address out for 15 minutes; ten in an hour lock the account until an
  emailed code, a password reset or an admin unlocks it. Both limits are settings (section 5).

Second factors, social login, recovery and every endpoint: [Authentication](docs/guide/04-authentication.md).

---

## 3. How to authorize

Authentication says who the caller is. Authorization says what they may do.

- A **permission** is `resource:action`, for example `agent:read`.
- A **role** is a named set of permissions, stored as data (not code).
- A **relationship** gives a user a role on one resource (`agent:42`) or on the global scope (everywhere).
- The **policy engine** collects the user's relationships on the global scope, the resource and its parents, and
  allows only when a role grants the permission. **An explicit deny wins, no match denies, any error denies.**

Four steps protect a resource:

```java
// 1. declare the resource type (metadata only, it grants nothing)
@AuthResource(value = "agent", actions = {"read", "update", "delete"})
public class Agent { ... }

// 2. seed roles at startup (safe to run on every start)
roles.assign("AGENT_OWNER",  new Permission("agent", "read"));
roles.assign("AGENT_OWNER",  new Permission("agent", "update"));
roles.assign("AGENT_VIEWER", new Permission("agent", "read"));

// 3. grant the creator a role when the resource is created (the library does not do this for you)
relationships.grant(PrincipalRef.user(auth.getName()), ResourceRef.of("agent", id), "AGENT_OWNER", auth.getName());

// 4. guard the method
@GetMapping("/api/agents/{id}")
@Authorize(value = "agent:read", resourceParam = "id")
Agent read(@PathVariable String id) { ... }
```

`roles` is the injected `RolePermissionPort`, `relationships` the injected `RelationshipPort`. A denied call answers
`403 ACCESS_DENIED` with a request id; the reason is logged on the server, never returned. A caller with no token gets
`401`. Administrators can create roles and grants at runtime through `/v1/auth/admin/...`.

Lists, sharing, runtime role management and "who may act on whom": [Authorization](docs/guide/05-authorization.md).

---

## 4. The annotations

| Annotation | Module | Put it on | What it does |
|---|---|---|---|
| `@Authorize` | `auth-spring` | a controller or service method | Asks the policy engine before the method runs. A denied call never reaches your code. |
| `@AuthResource` | `auth-core` | your entity class | Declares a resource type the engine can grant access to. Grants nothing by itself. |
| `@Sensitive` | `auth-core` | a field of your own user class | The library's endpoints never return it and never write it. |
| `@GeneratedId` | `auth-core` | the id field of a model | Says how its id is generated (prefix, letter case, length). |
| `@StrongPassword` | `auth-autoconfigure` | a field or parameter that takes a new password | Bean Validation against the password policy; the 400 lists which rules failed. |
| `@Audited` | `auth-audit` | a controller method | Controls whether and how the call is written to the audit trail. |

**`@Authorize(value, resourceParam, resourceType)`**
- `value`: the permission, `"agent:read"`.
- `resourceParam`: the name of the method parameter that holds the resource id. Leave it out to require a **global**
  grant, which suits admin endpoints: `@Authorize("system:config")`.
- `resourceType`: the type when it differs from the part of `value` before the colon.
- The id is read from the already-bound method argument, never re-parsed from the request. Your build must compile
  with `-parameters` (Spring Boot's Maven parent does).

**`@AuthResource(value, idField, actions, parentType, inheritableActions, abacAttributes)`**
- `value`: the type name used in permissions, `"agent"`.
- `actions`: the actions that exist on it. `parentType` and `inheritableActions` build a hierarchy, so a grant on a
  workspace can reach the agents in it, but only for the actions you list.
- `abacAttributes`: attributes that conditions may read. Conditions can only restrict a grant, never add one.
- Found by classpath scanning at startup. It has no framework dependency, so it works on JPA, Mongo or plain classes.

**`@Sensitive`.** Every field you add to your user class is part of the profile: it can be set at sign-up and changed
with `PATCH /accounts/{id}`. Mark a field `@Sensitive` when only the server should know or change it (an internal
score, a billing id, a tenant key). The same effect without the annotation: `tsk.auth.user.sensitive-fields`. To show
a field but stop clients changing it, use `tsk.auth.user.read-only-fields`.
See [Custom user fields](docs/guide/07-custom-user.md).

**`@GeneratedId(prefix, letters, randomLength)`.** Ids look like `prefix + time + random + time`, for example
`@GeneratedId(prefix = "US", letters = IdCase.UPPER)`. A subclass inherits it and may override it.

**`@StrongPassword`.** Checks length (8 characters up to 72 bytes by default, because BCrypt reads only 72 bytes),
character variety, a common-password list and, where known, the person's own email or name. `null` passes, so add
`@NotBlank` when the field is required. The rules are the `tsk.auth.password-policy.*` settings.

**`@Audited(action, subjectType, subject, scope, enabled)`.** Without it, a secured endpoint that changes something
(POST, PUT, PATCH, DELETE) is recorded automatically as `"<METHOD> <path>"`, so a new endpoint cannot be forgotten.
Add `@Audited` to name the action or record a read; use `@Audited(enabled = false)` to skip one. What changed from
what to what is recorded with `AuditTrail` in your code.

```java
@Authorize(value = "workspace:rename", resourceParam = "id")
@Audited(action = "workspace.rename", subjectType = "workspace", subject = "id", scope = "id")
@PutMapping("/workspaces/{id}")
void rename(@PathVariable String id, @RequestBody @Valid RenameRequest body) { ... }
```

---

## 5. Setting up application.yml

Every setting sits under `tsk.auth`. Two are required: `jwt.master-secret` and `bootstrap.owner`. A shape for
production:

```yaml
spring:
  datasource:
    url: ${DB_URL}
    username: ${DB_USER}
    password: ${DB_PASSWORD}
  jpa:
    hibernate:
      ddl-auto: none

tsk:
  auth:
    api:
      base-path: /v1/auth              # where the library's endpoints live
    jwt:
      master-secret: ${TSK_MASTER_SECRET}   # required; changing it ends every session
      access-expiry-ms: 600000         # access token lifetime (default 5 minutes)
    bootstrap:
      owner:                           # required: the first administrator
        email: ${OWNER_EMAIL}
        password: ${OWNER_PASSWORD}
    cookie:
      secure: true                     # default; set false only for local http
      same-site: Lax
    cors:
      allowed-origins:
        - https://app.example.com      # your frontend; leave empty when a gateway owns CORS
    client-ip:
      trust-proxy: true                # read X-Forwarded-For, only from these proxies:
      trusted-proxy-cidrs:
        - 10.0.0.0/8
    session:
      lockout-max-attempts: 5          # failures from one address before it is locked out
      lockout-duration: 15m
      account-max-failures: 10         # failures in the window before the account is locked
      account-failure-window: 1h
    password-policy:
      min-length: 8
      min-character-classes: 2
      reject-common: true
    providers:
      credential:
        enabled: true                  # password and PIN login
      mfa:
        totp:
          issuer: "My App"             # name shown in authenticator apps
```

Rules of thumb:
- Keep secrets in environment variables, never in a committed file.
- Add a module to the classpath, then switch it on under `tsk.auth.providers.*` (login methods) or its own prefix
  (`tsk.auth.email`, `tsk.auth.audit`, `tsk.auth.cache`, `tsk.auth.gateway`).
- When the guide and the code disagree, trust the code: each module's `*Properties` class lists every setting with its
  default.

Every setting, grouped by topic: [Configuration](docs/guide/03-configuration.md).

---

## 6. How it is built

```mermaid
flowchart TB
    subgraph app["Your Spring Boot application"]
        yours["Your controllers + your SecurityFilterChain with JwtAuthFilter"]
        starter["auth-spring-boot-starter"]
    end
    yours --> starter
    starter --> auto["auth-autoconfigure: endpoints, library security chain, login orchestrator"]
    auto --> spring["auth-spring: @Authorize aspect"]
    auto --> token["auth-token: RS256 tokens, key rotation"]
    auto --> core["auth-core: ports, models, policy engine"]
    spring --> core
    token --> core
    prov["Login methods and second factors"] --> core
    opt["Optional: mailer, audit, cache, Kafka, notifications, subscription, gateway"] --> core
    store["Storage adapters: JPA (PostgreSQL) or MongoDB"] --> core
```

Why it is shaped this way:

| Decision | Why |
|---|---|
| A library inside your app, not a separate auth server | One deployment to run, no network hop on every check, and your own data stays in your database. |
| `auth-core` holds only interfaces and models, with no framework | The rules are testable on their own, and storage or mail can change without touching them. |
| Every piece behind an interface, built-ins back off when you declare a bean | You can replace one endpoint group, the password policy or the storage without forking the library. |
| Small optional modules | You ship only what you use: no Kafka client in an app that does not publish events. |
| Fail closed | Any error, missing data or unknown case ends in a denial, never an accidental allow. |
| Short access tokens, refresh token in an HttpOnly cookie | Scripts cannot read the long-lived token, and a stolen access token expires in minutes. |
| Roles and grants are data | Administrators change access at runtime; no deploy needed. |

The request path, the login sequence, the decision flow and the deployment shapes, with the reasoning behind each:
[Architecture](docs/guide/10-architecture.md). Every module in one table: [Modules](docs/guide/11-modules.md).

---

## 7. Where to go next

| I want to... | Read |
|---|---|
| run the quick start step by step | [Quick start](docs/guide/02-quick-start.md) |
| set it up for real | [Configuration](docs/guide/03-configuration.md) |
| add TOTP, passkeys, SMS, social login, recovery | [Authentication](docs/guide/04-authentication.md) |
| protect my data per user | [Authorization](docs/guide/05-authorization.md) |
| run a gateway and services behind it | [Gateway](docs/guide/06-gateway.md) |
| add fields to my users | [Custom user fields](docs/guide/07-custom-user.md) |
| know if it is ready to ship | [Security and coverage](docs/guide/08-security-and-coverage.md) |
| see every feature in a running app | [the sample app, step by step](docs/guide/09-sample-walkthrough.md) |
| see the quality report | [SonarQube report](docs/reports/sonarqube-report.md) |
