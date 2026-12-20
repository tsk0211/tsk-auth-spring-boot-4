# tsk-auth sample

A small but complete application built **on top of** tsk-auth, as an outside developer would build it. It exists to
show how the library is used and to prove, with automated tests, that what the [guide](../docs/guide/README.md) says
is true.

```
browser ──► gateway :8090 ──► auth service :8080     /v1/auth/**  login, sign-up, sessions, accounts, admin
  (UI :4200 proxies to it)└─► agent service :8081    /api/**      the application's own data and rules
                                     both use ──►  PostgreSQL
```

| Part | Folder | What it shows |
|---|---|---|
| Auth service | [`backend`](backend) | The starter, every login method and second factor, **a custom user class** (`SampleUser extends JpaBaseUser`), your own Flyway migration, a dev outbox for SMS and email |
| Agent service | [`agent-service`](agent-service) | A service **behind the gateway**: identity from headers (`auth-downstream`), `@Authorize`, `@AuthResource`, roles, relationships, sharing |
| Gateway | [`gateway`](gateway) | Token validation, public and protected routes, forged-header protection |
| UI | [`frontend`](frontend) | An Angular console that exercises every endpoint and shows each request and response |
| Tests | [`it`](it) | Black-box tests: real jars, real PostgreSQL, real HTTP |
| Docker | [`docker`](docker) | One command to run everything |

## Run the tests

You need JDK 21, Maven 3.9 and Docker.

```bash
# 1. Install the library into your local Maven repository (from the repository root)
mvn clean install -DskipTests

# 2. Build the three services
mvn -f sample/backend/pom.xml       clean package -DskipTests
mvn -f sample/agent-service/pom.xml clean package -DskipTests
mvn -f sample/gateway/pom.xml       clean package -DskipTests

# 3. Run the suite (starts PostgreSQL in Docker and the three jars, then stops them)
mvn -f sample/it/pom.xml verify
```

Service logs of a test run are in `sample/it/target/it-logs/`.

## Run the whole thing

```bash
cd sample/docker
cp .env.example .env          # then fill in TSK_MASTER_SECRET and OWNER_PASSWORD
docker compose up --build
```

Open <http://localhost:4200>. Sign in as the platform owner with `OWNER_EMAIL` and `OWNER_PASSWORD`, or sign up.
Only the UI (4200) and the gateway (8090) are published; the two services are reachable only through the gateway on
purpose (see [Gateway](../docs/guide/06-gateway.md)).

Without Docker for the services, start PostgreSQL yourself and run the jars in this order: auth service, agent
service, gateway (the auth service creates the auth tables the agent service also uses).

```bash
export TSK_MASTER_SECRET=$(openssl rand -base64 32)   # keep the same value while the database lives
export OWNER_PASSWORD='choose-a-long-password'
java -jar backend/target/*.jar          # :8080
java -jar agent-service/target/*.jar    # :8081
java -jar gateway/target/*.jar          # :8090
```

Run `java` from a folder without an `application.properties`, or Spring Boot will load it.

## Where to look when you build your own

| You want to learn | Read |
|---|---|
| How to extend the user with your own fields | [`SampleUser`](backend/src/main/java/dev/tsk/sample/user/SampleUser.java), [`V1__sample_users.sql`](backend/src/main/resources/db/sample/migration/V1__sample_users.sql), [`SampleFlywayConfig`](backend/src/main/java/dev/tsk/sample/user/SampleFlywayConfig.java) |
| How to protect your own data per user and share it | [`AgentController`](agent-service/src/main/java/dev/tsk/sample/agent/AgentController.java), [`AgentService`](agent-service/src/main/java/dev/tsk/sample/agent/AgentService.java) |
| How to define roles and permissions, and create roles at runtime | [`AgentRoles`](agent-service/src/main/java/dev/tsk/sample/agent/AgentRoles.java), then the admin API in `AuthorizationIT.Z8` |
| How to secure a service behind a gateway | [`SecurityConfig`](agent-service/src/main/java/dev/tsk/sample/agent/config/SecurityConfig.java), [`ApiExceptionAdvice`](agent-service/src/main/java/dev/tsk/sample/agent/config/ApiExceptionAdvice.java), [`gateway/application.yml`](gateway/src/main/resources/application.yml) |
| How to plug in SMS and email delivery | [`dev/`](backend/src/main/java/dev/tsk/sample/dev) |
| What is configured and why | [`backend/application.yml`](backend/src/main/resources/application.yml) |

The guide chapter [The sample, step by step](../docs/guide/09-sample-walkthrough.md) ties every feature to the file
that implements it and the test that proves it.

## What the tests cover

| Test class | Proves |
|---|---|
| `AuthFlowIT` | Sign-up, login, tokens and cookies, refresh and the CSRF header, logout, sessions, lockout after 5 failures, identical answers for unknown users, password change |
| `CustomUserIT` | Your own typed fields at sign-up, in the profile and in PATCH; validation; the `@Sensitive` and read-only behaviours |
| `MfaIT` | TOTP (including replay protection), backup codes, SMS, step-up, WebAuthn enrollment start |
| `AuthorizationIT` | Owner, other user, anonymous; owner-only sharing; list filtering; global permissions; roles created at runtime and revoked |
| `GatewayIT` | Token checks, public routes, forged headers, direct access to the agent service, JWKS |
| `EmailIT` | Email verification (link and code) and password recovery |

Tests named `GAP_...` document behaviour the library does **not** provide (today: no sign-up rate limit). They pass
today and will tell you if that changes.

## What this sample cannot prove

Social login callbacks (needs a real identity provider), WebAuthn with a real security key, MongoDB, and real SMS or
email delivery.

## Rules the sample follows

No secrets in the repository (everything comes from the environment), PostgreSQL only, and the dev outbox
(`sample.dev-outbox.enabled`) is for demos: it publishes one-time codes over an open endpoint and must never be
switched on in a real deployment.
