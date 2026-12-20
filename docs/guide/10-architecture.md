# 10. Architecture

How tsk-auth is put together, how a request travels through it, and why it was designed that way.

## The idea

tsk-auth is a **library that runs inside your Spring Boot application**, not a separate identity server. You add a
starter, a storage adapter and the login methods you need. Your application then owns sign-up, login, sessions and
permissions, and keeps that data in its own database.

That choice fits applications that want full control over their users and no extra service to run. If you need one
identity server shared by many unrelated applications, a dedicated server (Keycloak, Cognito, Auth0) is the better fit;
tsk-auth can still sit behind it as a social or OIDC login.

## Layers

```mermaid
flowchart TB
    subgraph app["Your application"]
        yc["Your controllers and services"]
        ysc["Your SecurityFilterChain + JwtAuthFilter"]
    end
    subgraph wiring["Spring wiring"]
        starter["auth-spring-boot-starter"]
        auto["auth-autoconfigure: REST endpoints, library security chain, login orchestrator, lockout, rate limits"]
        aspect["auth-spring: @Authorize aspect, @AuthResource scanning"]
    end
    subgraph contracts["Contracts (no framework)"]
        core["auth-core: ports, models, policy engine, id generation, password policy"]
        token["auth-token: RS256 signing, key rotation, JWKS"]
    end
    subgraph plug["Plug-ins (each optional)"]
        prov["Login and second factors: credential, totp, webauthn, sms, oauth2, oidc, m2m"]
        mail["auth-mailer + tsk-email"]
        more["auth-audit, auth-cache, auth-kafka-producer, auth-notifications, auth-subscription"]
    end
    subgraph store["Storage (pick one)"]
        jpa["auth-adapter-jpa: SQL database + Flyway"]
        mongo["auth-adapter-mongo"]
    end
    yc --> aspect
    ysc --> auto
    starter --> auto
    auto --> core
    auto --> token
    aspect --> core
    prov --> core
    mail --> core
    more --> core
    jpa --> core
    mongo --> core
```

Arrows mean "uses". Everything points at `auth-core`: it defines the **ports** (interfaces such as `UserStore`,
`RelationshipPort`, `RolePermissionPort`, `SigningKeyStore`) and the other modules implement or call them.

## Design decisions and why

| Decision | Why | What it costs |
|---|---|---|
| **Ports and adapters.** `auth-core` has interfaces and models only. | The rules can be tested without Spring or a database, and storage, mail or SMS can change without touching them. | One more layer of indirection to read. |
| **Every piece replaceable.** Built-in beans are `@ConditionalOnMissingBean`; each endpoint group is an `*Api` interface. Built-ins carry the `Tsk` prefix. | An application can swap one endpoint group, the password policy or a store by declaring its own bean, with no fork. | Two implementations can exist; the application's always wins. |
| **Small optional modules.** | You ship only what you use. An app without Kafka carries no Kafka client. | More artifacts to choose from ([Modules](11-modules.md) helps). |
| **Fail closed.** | Any error, missing attribute or unknown case is a denial. A bug turns into a 403, not a data leak. | A misconfiguration shows up as denials you must investigate (the log has the reason and a request id). |
| **Two-step login** (`POST /sessions`, then `POST /sessions/{loginId}/factors`). | The same flow handles password, PIN, second factors and step-up. The first answer is identical for unknown users, so it does not reveal who has an account. | Two calls instead of one. |
| **Short access token, refresh token in an HttpOnly cookie, CSRF on refresh.** | Scripts cannot read the long-lived token; a stolen access token is useful for minutes only. | Logout ends the session, not an access token already issued. |
| **RS256 with rotating keys, encrypted at rest with a master secret.** | Other services can check tokens with the public key set at `/.well-known/jwks.json`, without calling the auth service. | Losing or changing the master secret ends every session. |
| **Roles, permissions and grants are data** (relationship-based access, optional attribute conditions). | Administrators change access at runtime, per resource, without a deploy. Conditions can only restrict. | You must grant the creator a role when a resource is created. |
| **Lockout per address and per account.** | Stops password guessing from one place and spread across many. | A shared office address can be locked out for the lockout duration. |
| **Classes under 300 lines, SonarQube clean.** | Each class has one job, so it is easy to read and to replace. | More, smaller files. |

## How a request is secured

```mermaid
flowchart TD
    R["Incoming request"] --> M{"One of tsk-auth's own paths?"}
    M -- "yes: /v1/auth, /.well-known, OAuth paths" --> L["Library chain: public routes, CSRF on refresh, lockout, rate limits"]
    M -- "no: your routes" --> Y["Your SecurityFilterChain with JwtAuthFilter"]
    Y --> T{"Valid access token?"}
    T -- "no" --> U["401"]
    T -- "yes" --> C["Your controller method"]
    C --> Z{"Has @Authorize?"}
    Z -- "no" --> X["Method runs"]
    Z -- "yes" --> P["Aspect asks the PolicyEngine"]
    P --> D{"Allowed?"}
    D -- "yes" --> X
    D -- "no" --> F["403 ACCESS_DENIED with a request id"]
```

The library's chain covers only its own paths (order 10). **Your routes need your own chain** that includes
`JwtAuthFilter` ([Quick start](02-quick-start.md), step 5).

## How a login works

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser or client
    participant A as Your app with tsk-auth
    participant D as Database
    B->>A: POST /v1/auth/accounts (email, password)
    A->>D: store the user with a BCrypt hash
    A-->>B: 201
    B->>A: POST /v1/auth/sessions (identifier)
    A-->>B: 201 pending, login id (same answer for unknown users)
    B->>A: POST /v1/auth/sessions/{loginId}/factors (password)
    alt the user has a second factor
        A-->>B: 200 mfa, factors on offer
        B->>A: POST the same path with the code
    end
    A->>D: create the session
    A-->>B: 201 access token + cookies _rf (HttpOnly), _sid, XSRF-TOKEN
    B->>A: POST /v1/auth/sessions/{sessionId}/tokens + X-XSRF-TOKEN
    A-->>B: 200 new access token, refresh token rotated
```

A refresh token used twice is treated as stolen: the session ends.

## How an authorization decision is made

```mermaid
flowchart LR
    A["User + permission + optional resource"] --> R1["Collect the user's relationships on the global scope, the resource and its parents"]
    R1 --> R2["Apply attribute conditions (they can only restrict)"]
    R2 --> E{"Any explicit deny?"}
    E -- "yes" --> DENY["Deny"]
    E -- "no" --> G{"A role grants the permission?"}
    G -- "yes" --> ALLOW["Allow"]
    G -- "no" --> DENY
```

No match means deny, and any error means deny. Details: [Authorization](05-authorization.md).

## Deployment shapes

```mermaid
flowchart LR
    subgraph A["A. One application"]
        a1["Browser"] --> a2["Your app with tsk-auth"]
    end
    subgraph B["B. Gateway in front"]
        b1["Browser"] --> b2["Spring Cloud Gateway with auth-gateway"]
        b2 --> b3["Auth service with tsk-auth"]
        b2 --> b4["Your services with auth-downstream"]
    end
```

Behind a gateway, turn CORS off on the auth service (the gateway owns it), and make sure downstream services can be
reached **only** through the gateway. With more than one instance, add Redis so lockout and rate limits are shared.
Details: [Gateway](06-gateway.md).

## Repository layout

```
tsk-auth/
├── pom.xml                     parent build of every library module
├── README.md                   overview
├── TSK_AUTH_GUIDE.md           start here
├── auth-core/  auth-token/     contracts and tokens
├── auth-autoconfigure/  auth-spring/  auth-spring-boot-starter/
├── auth-provider-*/            login methods and second factors
├── auth-adapter-jpa/  auth-adapter-mongo/
├── auth-audit/ auth-cache/ auth-mailer/ tsk-email/ auth-gateway/ auth-downstream/
├── auth-kafka-producer/ auth-notifications/ auth-subscription/
├── sample/                the sample app: a running, tested application on the library
└── docs/
    ├── guide/                  the pages of this guide
    ├── reports/                SonarQube report
    └── CHANGELOG.md
```
