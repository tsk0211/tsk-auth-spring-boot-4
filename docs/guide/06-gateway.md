# 6. Gateway and multiple services

You do **not** need a gateway. The simplest setup is one Spring Boot app with the starter (the
[Quick start](02-quick-start.md)). Read this chapter when you have a Spring Cloud Gateway in front of your services,
or several services behind one auth service.

## Three ways to run it

| Mode | Who is at the edge | `tsk.auth.cors.enabled` | What each service does |
|---|---|---|---|
| **A. One app** | the app itself | `true` (default) | Authentication, CORS and your endpoints, all in one. |
| **B. Spring Cloud Gateway** (`auth-gateway`) | the gateway | `false` on the auth service | The gateway validates tokens and owns CORS. |
| **C. nginx, ingress or a cloud API gateway** | the proxy | `false` | The proxy owns CORS; services validate the forwarded identity. |

The classic bug in B and C is `Access-Control-Allow-Origin contains multiple values`. Two things add CORS headers.
Find the second owner and turn it off: behind a gateway, set `tsk.auth.cors.enabled: false` on the auth service.

## The topology

```
browser ──► gateway ──► auth service     (runs the starter; /v1/auth/**, /.well-known/**, OAuth paths)
                   ├──► your service A   (auth-downstream, or validates JWTs itself)
                   └──► your service B
```

The browser only talks to the gateway. Everything the browser needs (login, tokens, your APIs) is on the gateway's
one origin, which is also why cookies work.

## Step 1: the auth service

A normal app with the starter, a storage adapter and providers. Set:

```yaml
tsk:
  auth:
    api-gateway-url: https://api.example.com   # the gateway's public URL; used for social-login redirects
    cors:
      enabled: false                           # the gateway owns CORS
    client-ip:
      trust-proxy: true                        # so lockout sees real client IPs
      trusted-proxy-cidrs: [10.0.0.0/8]        # the gateway's network
```

## Step 2: the gateway

Add `auth-gateway` plus `spring-cloud-starter-gateway` (Spring Cloud `2025.0.x` with tsk-auth 1.x, `2026.0.x` with 2.x):

```xml
<dependency>
  <groupId>store.kulkarni.tsk</groupId>
  <artifactId>auth-gateway</artifactId>
  <version>2.0.0</version>
</dependency>
```

```yaml
tsk:
  auth:
    gateway:
      jwks-url: http://auth-service:8080/.well-known/jwks.json   # where to fetch the public keys
      jwks-cache-seconds: 300
      user-id-header: X-User-Id
      user-global-roles-header: X-User-Global-Roles
      strip-identity-headers: true     # default: remove X-User-* from EVERY incoming request (see below)

spring:
  cloud:
    gateway:
      routes:
        - id: auth-flow                      # the auth service: no token needed
          uri: http://auth-service:8080
          predicates:
            - Path=/v1/auth/**, /.well-known/**, /oauth/token, /login/oauth2/**, /oauth2/**
        - id: public-products                # a public route of one of your services
          uri: http://shop-service:8081
          predicates:
            - Path=/api/shop/products, /api/shop/products/**
        - id: shop-protected                 # everything else needs a valid token
          uri: http://shop-service:8081
          predicates:
            - Path=/api/shop/**
          filters:
            - TskAuthJwt
```

Order matters: put the specific public routes **before** the protected ones.

What the `TskAuthJwt` filter does for every request on a protected route:
- lets CORS preflight (`OPTIONS`) through;
- answers `401` (`TOKEN_MISSING`, `TOKEN_INVALID` or `TOKEN_EXPIRED`) if the bearer token is missing or bad;
- validates the signature against the keys from `jwks-url` (cached);
- **removes** any `X-User-Id`, `X-User-Global-Roles` and email-verified headers the client sent, then adds its own
  from the token. A client cannot spoof them through the gateway.

## Step 3: the services behind the gateway

Add `auth-downstream` to a service that should trust the gateway:

```xml
<dependency>
  <groupId>store.kulkarni.tsk</groupId>
  <artifactId>auth-downstream</artifactId>
  <version>2.0.0</version>
</dependency>
```

It reads `X-User-Id` and `X-User-Global-Roles`, builds the Spring Security context (`ROLE_<role>` for each global
role), and requires authentication for everything except actuator and OpenAPI paths. There is no JWT validation, no
CORS and no database in this service. Your controllers then use `Authentication` as in a single app.

> **This is a trust relationship. A downstream service must only be reachable through the gateway.** If a client can
> call the service directly, it can send its own `X-User-Id` and become anyone. Put it on a private network or
> firewall it so only the gateway can reach it.

Notes:
- `auth-downstream` has no properties, and it reads the header names `X-User-Id` and `X-User-Global-Roles` as fixed
  values. If you rename the headers on the gateway, the downstream filter will not find them.
- Only **global** roles travel in headers. Anything resource-scoped (`@Authorize` with relationships) needs the
  relationship and role data, so a service that uses it should run the full starter and a storage adapter, or call
  the auth service.
- If you would rather have each service validate the JWT itself, use Spring's
  `spring-boot-starter-oauth2-resource-server` pointed at the auth service's `jwks-uri`. Then you do not need the
  header trust at all.

## A worked example: a service that also uses `@Authorize`

[`sample/agent-service`](../../sample/agent-service) is a service behind the gateway that trusts the gateway's
identity **and** protects its own data with `@Authorize`, roles and relationships. It is tested end to end by
[`GatewayIT`](../../sample/it/src/test/java/dev/tsk/sample/it/GatewayIT.java) and
[`AuthorizationIT`](../../sample/it/src/test/java/dev/tsk/sample/it/AuthorizationIT.java). What it needed, and why:

| Need | Why |
|---|---|
| `auth-downstream`, `auth-spring`, `auth-core`, `auth-adapter-jpa`, `aspectjweaver` | identity from headers, `@Authorize`, the ports, storage for roles and relationships |
| **`spring-boot-starter-security`, added by you** | `auth-downstream` does not bring Spring Security with it |
| The same database as the auth service | roles and relationships live there; `@Authorize` reads them directly |
| **Your own `SecurityFilterChain`** with `GatewayHeaderAuthFilter` and a `401` entry point ([`SecurityConfig`](../../sample/agent-service/src/main/java/dev/tsk/sample/agent/config/SecurityConfig.java)) | the module's default chain answers `403` (not `401`) when no identity arrived, and backs off as soon as you declare one |
| **An exception advice** for `PermissionDeniedException` ([`ApiExceptionAdvice`](../../sample/agent-service/src/main/java/dev/tsk/sample/agent/config/ApiExceptionAdvice.java)) | the library's ready-made handler (`403 {"code":"ACCESS_DENIED","permission":...,"requestId":...}`) lives in the full starter. Without your own, a denied call is an **empty `403`** |
| Your own Flyway bean, because Spring Boot's backs off ([`AgentFlywayConfig`](../../sample/agent-service/src/main/java/dev/tsk/sample/agent/config/AgentFlywayConfig.java)) | see [chapter 7](07-custom-user.md#3-run-your-migration-with-your-own-flyway-bean) |
| Seed your roles at startup ([`AgentRoles`](../../sample/agent-service/src/main/java/dev/tsk/sample/agent/AgentRoles.java)) | see [Authorization](05-authorization.md) |

With this version of the library the service needs **no** `@EntityScan`, no `@EnableJpaRepositories` and no `IdAssigner`
bean of its own: the JPA adapter registers its entities alongside the application's, and supplies a default id
generator when the full starter is absent. (Older versions needed all three, and a `@DependsOn("tskAuthFlyway")` on the
service's own Flyway bean; add them if you are on an older version.)

**Identity headers never come from the caller.** A global filter removes `X-User-Id`, `X-User-Global-Roles` and
`X-User-Email-Verified` from every request entering the gateway, before any route filter, so a route that does not use
`TskAuthJwt` (a public route, or one that lacks the filter by mistake) can no longer pass a forged identity to the service
behind it. `TskAuthJwt` then sets the headers it vouches for. Switch it off with `tsk.auth.gateway.strip-identity-headers=false`
only if something else in front already does this.

Proven by the tests: a forged `X-User-Id` sent through the gateway is replaced by the real identity; a call to the
service **directly** without headers is `401`; a call to it directly **with** forged headers is **accepted** (that is
the trust relationship, and the reason its port must not be published).

## nginx / ingress (mode C)

Terminate CORS at the proxy, set `tsk.auth.cors.enabled: false`, and pass the client IP header the auth service is
configured to trust (`client-ip.trusted-header`, default `X-Forwarded-For`). Route `/v1/auth/**`,
`/.well-known/**`, `/oauth/token`, `/login/oauth2/**` and `/oauth2/**` to the auth service.

## Cookies behind a gateway

The refresh cookie is scoped to a path (default the API base path). With one gateway origin this just works. If your
frontend and API are on different sites, you need `same-site: None` with `secure: true` and an HTTPS setup, which
is a browser policy matter. Prefer serving both under one origin.

## The sample

`sample/` is this wiring as a running, tested application: `sample/gateway` (the routes above), `sample/backend`
(the auth service), `sample/agent-service` (a service behind the gateway), a docker-compose setup in
`sample/docker`, and `sample/it`, which starts the stack and tests it through the gateway. See
[The sample, step by step](09-sample-walkthrough.md).
