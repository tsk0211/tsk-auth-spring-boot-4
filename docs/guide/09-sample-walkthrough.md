# 9. The sample, step by step

[`sample/`](../../sample/README.md) is a small application built **on top of** tsk-auth, the way an outside developer
would build one. Every claim in this guide that matters is checked there by an automated test that starts PostgreSQL,
launches the real services and calls them over HTTP. This chapter is the map: what each part is for, which file shows
it, and which test proves it.

```
browser ──► gateway :8090 ──► auth service :8080      the library's endpoints + your custom user
                          └─► agent service :8081     your own data, protected by @Authorize
                                    both use ──►  PostgreSQL
```

## How to read it

1. Run it (see [`sample/README.md`](../../sample/README.md)): three commands to build, one to run the tests.
2. Open the file named in the table, read its comments (they explain *why*, not just *what*), then the test.
3. Copy the pattern into your own application and change the names.

## Feature map

### Sign-up, login and sessions
| What | Where it lives | Proven by |
|---|---|---|
| Sign-up, login, tokens, three cookies | the library; configured in [`backend/application.yml`](../../sample/backend/src/main/resources/application.yml) | `AuthFlowIT.A1`, `A2` |
| Refresh needs the CSRF header | the library | `AuthFlowIT.A3` |
| Logout, sessions list, end all but current | the library | `AuthFlowIT.A4`, `A7` |
| Wrong password and unknown user look the same; lockout after 5 failures | the library | `AuthFlowIT.A5`, `A6` |
| Change password | the library | `AuthFlowIT.A10` |
| Enabled login methods | `GET /v1/auth/providers` | `AuthFlowIT.A9` |

### Extending the user (your own fields)
| What | Where it lives | Proven by |
|---|---|---|
| A user class with typed fields | [`SampleUser`](../../sample/backend/src/main/java/dev/tsk/sample/user/SampleUser.java) | `CustomUserIT.U1` |
| The table | [`V1__sample_users.sql`](../../sample/backend/src/main/resources/db/sample/migration/V1__sample_users.sql) | `CustomUserIT.U1` |
| Running your migration beside the library's | [`SampleFlywayConfig`](../../sample/backend/src/main/java/dev/tsk/sample/user/SampleFlywayConfig.java) | the app starting at all |
| Making Spring find your entity | [`SampleApplication`](../../sample/backend/src/main/java/dev/tsk/sample/SampleApplication.java) | `CustomUserIT` (the fields exist only if it is found) |
| Validation, nothing saved on error | `@NotBlank`, `@Size` ... on the fields | `CustomUserIT.U2` |
| `@Sensitive` and read-only fields | `SampleUser`, `read-only-fields` in `application.yml` | `CustomUserIT.U3`, `U5` |
| PATCH changes only what is sent; `null` clears | the library | `CustomUserIT.U4` |
| Users created without sign-up (the owner) | `jakarta.persistence.validation.mode: none` | `CustomUserIT.U6` |

### Second factors
| What | Where it lives | Proven by |
|---|---|---|
| TOTP, replay protection, backup codes | `auth-provider-totp` | `MfaIT.M1`, `M2`, `M3`, `M6` |
| Removing a factor needs a step-up code | the library | `MfaIT.M4` |
| SMS delivery through your own sender | [`CapturingSmsSender`](../../sample/backend/src/main/java/dev/tsk/sample/dev/CapturingSmsSender.java) | `MfaIT.M5` |
| WebAuthn (security keys, passkeys) | `auth-provider-webauthn`, `rp-id` and `origins` in `application.yml` | `MfaIT.M7` (start of enrollment only) |

### Roles, permissions and sharing
| What | Where it lives | Proven by |
|---|---|---|
| Declaring a resource | [`Agent`](../../sample/agent-service/src/main/java/dev/tsk/sample/agent/Agent.java) (`@AuthResource`) | `AuthorizationIT.Z1` |
| Seeding roles and permissions | [`AgentRoles`](../../sample/agent-service/src/main/java/dev/tsk/sample/agent/AgentRoles.java) | `AuthorizationIT.Z8` (the admin API sees them) |
| Guarding endpoints | [`AgentController`](../../sample/agent-service/src/main/java/dev/tsk/sample/agent/AgentController.java) (`@Authorize`) | `AuthorizationIT.Z1`, `Z2` |
| Granting the creator ownership | [`AgentService.create`](../../sample/agent-service/src/main/java/dev/tsk/sample/agent/AgentService.java) | `AuthorizationIT.Z1` |
| Owner-only sharing; viewer vs editor; revoke | `AgentService.share`, `unshare` | `AuthorizationIT.Z3`, `Z4` |
| Lists filtered per caller | `AgentService.listVisibleTo` | `AuthorizationIT.Z5`, `Z7` |
| A global permission | `@Authorize("system:config")` in [`PlatformController`](../../sample/agent-service/src/main/java/dev/tsk/sample/agent/PlatformController.java) | `AuthorizationIT.Z6` |
| **Creating a role at runtime and granting it** | the admin API, see [chapter 5](05-authorization.md#managing-roles-and-grants-at-runtime-step-by-step) | `AuthorizationIT.Z8`, `Z9` |
| The structured `403` body | [`ApiExceptionAdvice`](../../sample/agent-service/src/main/java/dev/tsk/sample/agent/config/ApiExceptionAdvice.java) | `AuthorizationIT.Z1` |

### The gateway and the service behind it
| What | Where it lives | Proven by |
|---|---|---|
| Token validation, public and protected routes | [`gateway/application.yml`](../../sample/gateway/src/main/resources/application.yml) | `GatewayIT.G2`, `G3` |
| Forged identity headers are ignored | the `TskAuthJwt` filter | `GatewayIT.G4` |
| The service trusts the gateway, so it must not be exposed | [`SecurityConfig`](../../sample/agent-service/src/main/java/dev/tsk/sample/agent/config/SecurityConfig.java) | `GatewayIT.G5` |
| Public signing keys | `/.well-known/jwks.json` | `GatewayIT.G6` |

### Email
| What | Where it lives | Proven by |
|---|---|---|
| Verification by link, and by code in the same browser | `auth-mailer`; transport in [`CapturingEmailSender`](../../sample/backend/src/main/java/dev/tsk/sample/dev/CapturingEmailSender.java) | `EmailIT.R1`, `R2` |
| Password recovery, single use, ends old sessions | `auth-mailer` | `EmailIT.R3`, `R4` |

### Behaviors the library does not provide (documented as tests named `GAP_...`)
- Sign-up is not rate limited (`AuthFlowIT.GAP_sign_up_has_no_rate_limit`).

If the library changes that, its test fails and tells you to update the guide.

### Problems the sample found that are now fixed in the library
Each has a real test: a malformed email is a `400` (`AuthFlowIT.A11`); a missing token on a protected library route is a
`401`, not a redirect (`A12`); and the sample's applications need no `@EntityScan`, no `IdAssigner` bean and no Flyway
ordering workaround (the whole suite starting at all proves it).

## The dev outbox (sample only)

`sample.dev-outbox.enabled=true` registers an `SmsSender` and an `EmailSender` that keep every message in memory and
serve them at `GET /dev/outbox`, so a developer (or a test) can read one-time codes and links without a provider. The
endpoint is open on purpose and **must never be switched on in a real deployment**. It also shows how to plug in your
own SMS or mail transport: register a bean that implements the one-method interface.

