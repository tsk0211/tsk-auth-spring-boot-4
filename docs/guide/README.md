# tsk-auth guide pages

Start with the [tsk-auth guide](../../TSK_AUTH_GUIDE.md): it has the quick start, authentication, authorization, the
annotations and the YAML setup on one page. The pages below go deeper.

| # | Page | Read it when |
|---|---|---|
| 1 | [Introduction](01-introduction.md) | You want to know what you get, and what you do not get. |
| 2 | [Quick start](02-quick-start.md) | You want a login working, step by step, with every `curl` call. |
| 3 | [Configuration](03-configuration.md) | You are setting it up for real: secrets, cookies, database, mail. |
| 4 | [Authentication](04-authentication.md) | You need the login flow, MFA, WebAuthn, social login, recovery. |
| 5 | [Authorization](05-authorization.md) | You need to decide who may do what (`@Authorize`, `@AuthResource`). |
| 6 | [Gateway](06-gateway.md) | You run a gateway or several services in front of or behind the auth service. |
| 7 | [Custom user fields](07-custom-user.md) | Your users need more than an email and a password. |
| 8 | [Security and coverage](08-security-and-coverage.md) | You are about to go live. Includes what the library does **not** cover. |
| 9 | [the sample app, step by step](09-sample-walkthrough.md) | You want to see every feature working in a real, tested application. |
| 10 | [Architecture](10-architecture.md) | You want to know how it is built and why. |
| 11 | [Modules](11-modules.md) | You are choosing which modules to add. |
| 12 | [Event streaming](12-event-streaming.md) | You want auth events in Kafka, Redis or RabbitMQ. |
| 13 | [Subscriptions](13-subscriptions.md) | You sell plans: trials, quotas, upgrades and renewals through Stripe or Razorpay. |

Also: the [SonarQube report](../reports/sonarqube-report.md) and the [changelog](../CHANGELOG.md).

When this guide and the code disagree, trust the code: the `*Properties` classes list every setting, and the
`*Api.java` interfaces in `auth-autoconfigure/.../controller/` describe every endpoint.

The library is working and tested, but it is young and has had few independent reviews. Page 8 lists exactly what has
been checked and what has not.
