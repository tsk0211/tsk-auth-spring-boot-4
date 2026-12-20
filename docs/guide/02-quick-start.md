# 2. Quick start

Goal: a Spring Boot app with working sign-up, login, a protected endpoint, refresh and logout. About 20 minutes.

You need: **JDK 21**, **Maven 3.9+**, `curl`, and **Docker** (to run PostgreSQL in one command). You can use any
PostgreSQL instead of Docker.

> **Why not H2?** The auth tables use PostgreSQL column types (`TIMESTAMPTZ` and others). H2 refuses the schema, even
> in its PostgreSQL compatibility mode. PostgreSQL is the tested database; MongoDB is supported through
> `auth-adapter-mongo`.

This quick start was run end to end against the current code (sign-up, login, protected call, refresh, logout).

## Step 1 — Get the library

Pick one:

**A. Build it locally** (simplest while you try it out):

```bash
git clone https://github.com/tsk0211/tsk-auth-spring-boot-4.git
cd tsk-auth-spring-boot-4
mvn clean install -DskipTests
```

This puts every module into your local Maven cache (`~/.m2`) under `store.kulkarni.tsk`. The version is whatever the root
`pom.xml` says (for example `2.0.0`); use that version in Step 3.

**B. Use Maven Central**, once a release is published there under `store.kulkarni.tsk`: skip this step and add the
dependencies in Step 3 as they are.

## Step 2 — Create a Spring Boot project

Go to <https://start.spring.io>: Maven, Java 21, Spring Boot 3.5.x, and add **Spring Web** and **Spring Security**.
Download and unzip it. (If you already have a project, use that.)

## Step 3 — Add the dependencies

In your `pom.xml`, inside `<dependencies>`:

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

<!-- storage plumbing: JPA, the schema migrations, and the PostgreSQL driver -->
<dependency>
  <groupId>org.springframework.boot</groupId>
  <artifactId>spring-boot-starter-data-jpa</artifactId>
</dependency>
<dependency>
  <groupId>org.flywaydb</groupId>
  <artifactId>flyway-core</artifactId>
</dependency>
<dependency>
  <groupId>org.flywaydb</groupId>
  <artifactId>flyway-database-postgresql</artifactId>
</dependency>
<dependency>
  <groupId>org.postgresql</groupId>
  <artifactId>postgresql</artifactId>
  <scope>runtime</scope>
</dependency>
```

> **Do not skip Flyway.** The adapter creates its own tables with Flyway, and it only does so when `flyway-core` is
> on the classpath. Without it the app starts but the tables do not exist.

Start a PostgreSQL to use (throwaway; stop it any time with `docker stop qs-pg`):

```bash
docker run -d --rm --name qs-pg -e POSTGRES_PASSWORD=demo -e POSTGRES_DB=demo -p 5432:5432 postgres:17
```

## Step 4 — Configure

Create `src/main/resources/application.yml`:

```yaml
spring:
  datasource:
    url: jdbc:postgresql://localhost:5432/demo
    username: postgres
    password: demo
  jpa:
    hibernate:
      ddl-auto: none        # Flyway owns the auth tables

tsk:
  auth:
    jwt:
      master-secret: ${TSK_MASTER_SECRET}      # required, see below
    providers:
      credential:
        enabled: true
    bootstrap:
      owner:                                    # required: the first administrator, created at startup
        email: owner@mydomain.test
        password: ${OWNER_PASSWORD}
    cookie:
      secure: false         # local http only. Leave the default (true) in production.
      same-site: Lax
    registration:
      allow-reserved-email-domains: true        # lets you sign up as ana@example.com while testing
```

Set the two secrets in your shell (never put them in a file you commit):

```bash
export TSK_MASTER_SECRET=$(openssl rand -base64 32)
export OWNER_PASSWORD='change-me-please-123'
```

`TSK_MASTER_SECRET` encrypts the token signing keys and cookie keys stored in the database. **If you lose it or
change it, existing sessions stop working.** Keep it somewhere safe.

## Step 5 — Protect your own endpoints

The library's security only covers its own paths (`/v1/auth/**`, `/.well-known/**`, `/oauth/**`, the OAuth
browser-flow paths). **Your routes need your own Spring Security configuration**, and it must include the library's
`JwtAuthFilter`. Without that filter, every request with a valid token is still rejected with 403.

Create `SecurityConfig.java`:

```java
package com.example.demo;

import dev.tsk.auth.autoconfigure.security.JwtAuthFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
public class SecurityConfig {

    @Bean
    @Order(20)   // the library's own chain runs first (order 10) and only matches its paths
    SecurityFilterChain appChain(HttpSecurity http, JwtAuthFilter jwtAuthFilter) throws Exception {
        return http
            .csrf(AbstractHttpConfigurer::disable)   // the API uses bearer tokens, not form posts
            .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/public/**").permitAll()
                .anyRequest().authenticated())
            // without this line, a request with no token gets Spring's default 403 instead of 401
            .exceptionHandling(e -> e.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
            .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class)
            .build();
    }
}
```

And one endpoint to test with, `HelloController.java`:

```java
package com.example.demo;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HelloController {

    @GetMapping("/api/hello")
    String hello(Authentication auth) {
        // auth.getName() is the user's id. auth.getAuthorities() holds ROLE_<role> entries.
        return "Hello, user " + auth.getName();
    }
}
```

## Step 6 — Run and try it

```bash
mvn spring-boot:run
```

All library endpoints live under `/v1/auth` (changeable with `tsk.auth.api.base-path`). In another terminal:

```bash
# 1. Create an account (password: at least 8 characters, at most 72 bytes)
curl -i -X POST localhost:8080/v1/auth/accounts \
  -H 'Content-Type: application/json' \
  -d '{"email":"ana@example.com","password":"long-password-1"}'
# → 201 Created

# 2. Start a login. The answer contains a login id (starts with "ls")
curl -s -X POST localhost:8080/v1/auth/sessions \
  -H 'Content-Type: application/json' \
  -d '{"identifier":"ana@example.com"}'
# → {"id":"ls...","status":"pending","next":...}

# 3. Submit the password for that login (-c saves the cookies)
curl -s -c cookies.txt -X POST localhost:8080/v1/auth/sessions/<LOGIN_ID>/factors \
  -H 'Content-Type: application/json' \
  -d '{"value":"long-password-1"}'
# → 201 {"status":"active","accessToken":"...","sessionId":"SE...","expiresInMs":...,"userId":"US...","role":...}
# cookies set: _rf (HttpOnly refresh token), _sid (session id), XSRF-TOKEN (CSRF token)

# 4. Call your protected endpoint with the access token
curl -i localhost:8080/api/hello                                   # → 401 (no token)
curl -i localhost:8080/api/hello -H "Authorization: Bearer <ACCESS_TOKEN>"   # → 200 "Hello, user US..."

# 5. Get a new access token from the refresh cookie.
#    This call is CSRF-protected: echo the XSRF-TOKEN cookie value in the X-XSRF-TOKEN header.
curl -s -b cookies.txt -X POST localhost:8080/v1/auth/sessions/<SESSION_ID>/tokens \
  -H 'X-XSRF-TOKEN: <value of the XSRF-TOKEN cookie>'
# → 200 {"accessToken":"..."}      (refused with 401 or 403 if the header is missing)

# 6. Log out this device
curl -i -X DELETE localhost:8080/v1/auth/sessions/<SESSION_ID> \
  -H "Authorization: Bearer <ACCESS_TOKEN>"
# → 200. After this the refresh call answers 401.
```

If step 4 returns 200, you have a working authenticated Spring Boot app. A wrong password answers
`401 {"success":false,"message":"Invalid credentials"}`.

Two behaviors to know now:
- **Logout ends the session, not the access token.** The access token you already hold keeps working until it expires
  (5 minutes by default, `tsk.auth.jwt.access-expiry-ms`). This is the usual trade-off of stateless tokens. Lower the
  expiry if you need a tighter window.
- **A browser frontend must send the CSRF header on refresh.** Read the `XSRF-TOKEN` cookie and send its value as
  `X-XSRF-TOKEN`. See [Authentication](04-authentication.md).

## What can go wrong

| Symptom | Likely cause |
|---|---|
| App will not start, message mentions `master-secret` | `TSK_MASTER_SECRET` is not exported in the shell that runs the app. |
| App will not start, message mentions `bootstrap.owner` | `bootstrap.owner.email` and `password` are both required. |
| Start works, but queries fail with "table not found" | `flyway-core` is missing from your dependencies. |
| Start fails with `Unknown data type "TIMESTAMPTZ"` | You are using H2. Use PostgreSQL. |
| Start fails with `Cannot load driver class: org.postgresql.Driver` while you configured another database | You started Java from a folder that contains an `application.properties` (Spring Boot reads it from the working directory). Run from a different folder or set `--spring.config.location`. |
| Login, tokens or refresh suddenly fail with "Failed to decrypt key material — wrong master secret?" in the log | `TSK_MASTER_SECRET` differs from the one the database was created with. Use the same value every run (a fresh random value each run only works with an empty database). |
| Refresh is refused (401 or 403) | The `X-XSRF-TOKEN` header is missing or does not match the `XSRF-TOKEN` cookie. |
| Sign-up returns 400 for `…@example.com` | Reserved domains are refused. Use a real-looking domain or set `registration.allow-reserved-email-domains: true` (testing only). |
| Valid token, but 403 on your own endpoint | Your chain does not include `JwtAuthFilter` (Step 5). |
| Browser never keeps the login | `cookie.secure: true` over plain http, or the cookie path does not match. See [Configuration](03-configuration.md). |

## Next

- Move to PostgreSQL and real settings: [Configuration](03-configuration.md).
- Add TOTP, WebAuthn, social login: [Authentication](04-authentication.md).
- Decide who may do what: [Authorization](05-authorization.md).
