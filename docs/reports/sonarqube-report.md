# SonarQube report: public/boot-4

Scanned on 19 Dec 2026 with SonarQube Community 26.12, after the full build and test run
(`mvn verify` with JaCoCo, against real MongoDB 7, PostgreSQL 16 and Redis 7), in this repository's
"Library quality scan" workflow.
Code scanned: public/boot-4 `5f1e2f0` (Spring Boot 4.2).

## Result

| Measure | Value |
|---|---|
| Quality gate | Passed |
| Bugs | 0 (rating A) |
| Vulnerabilities | 0 (rating A) |
| Security hotspots | 0 |
| Code smells | 0 (maintainability A) |
| Duplicated lines | 1.4% |
| Coverage | 90.1% (lines 94.4%, branches 81.2%) |
| Tests | 2,646 run, 0 failed, 0 skipped |
| Lines of code | 42,532 |

## Coverage by module

Line coverage is what the 90% target is measured on; "Coverage" is SonarQube's combined line and branch figure.

| Module | Line coverage | Coverage | Duplicated lines |
|---|---|---|---|
| auth-adapter-jpa | 93.5% | 89.7% | 4.9% |
| auth-adapter-mongo | 92.4% | 88.4% | 4.8% |
| auth-audit | 92.5% | 88.3% | 0.0% |
| auth-autoconfigure | 91.7% | 87.4% | 0.4% |
| auth-cache | 98.8% | 94.1% | 0.0% |
| auth-core | 96.8% | 94.7% | 3.0% |
| auth-downstream | 100.0% | 100.0% | 0.0% |
| auth-events | 100.0% | 99.0% | 0.0% |
| auth-gateway | 95.0% | 93.2% | 0.0% |
| auth-kafka-producer | 100.0% | 100.0% | 0.0% |
| auth-mailer | 96.6% | 91.2% | 0.2% |
| auth-notifications | 94.3% | 88.5% | 1.8% |
| auth-provider-credential | 100.0% | 100.0% | 0.0% |
| auth-provider-m2m | 97.5% | 92.9% | 0.0% |
| auth-provider-oauth2 | 97.7% | 94.1% | 0.0% |
| auth-provider-oidc | 99.4% | 91.5% | 0.0% |
| auth-provider-sms | 100.0% | 97.8% | 2.9% |
| auth-provider-totp | 95.3% | 90.0% | 3.4% |
| auth-provider-webauthn | 91.0% | 84.7% | 0.0% |
| auth-rabbitmq-events | 100.0% | 100.0% | 0.0% |
| auth-redis-events | 95.0% | 91.6% | 0.0% |
| auth-spring | 97.1% | 94.5% | 0.0% |
| auth-subscription | 99.6% | 96.3% | 0.3% |
| auth-token | 100.0% | 98.0% | 0.0% |
| tsk-email | 92.9% | 85.6% | 0.7% |
| tsk-payments | 95.0% | 87.8% | 1.6% |
| tsk-payments-razorpay | 97.8% | 93.0% | 0.0% |
| tsk-payments-stripe | 98.9% | 94.2% | 0.0% |

## Open issues

None.

## What changed in this round

1. **Every module now has at least 90% line coverage.** Overall line coverage went from 80.3% (18 Dec) to
   94.4%, and SonarQube's combined line and branch figure from 76.3% to 90.1%. 2,646 tests run, up from 2,239. The new
   tests check behaviour (failed sign-ins, expired codes, refused payments, broken stores, wrong settings), not just
   getters. The biggest gains: `auth-core` 60% to 97%, `auth-provider-oauth2` 63% to 98%, `tsk-payments` 65% to 95%,
   Stripe 70% to 99%.
2. **Duplicated code removed.** The PIN and password sign-in checks now share `TskSecretAuthProvider`, and the SMS and
   email second factors share `TskCodeMfaProvider` in `auth-core`. Behaviour is the same, and both stay replaceable.
3. **What's still duplicated, and why.** The rest (about 1.4% overall) is mostly the same fields copied between the core
   models, the JPA entities and the MongoDB documents. Merging those would change how storage works, so it stays.

A few lines can't be covered without outside systems: the RabbitMQ module is tested with a mocked broker (CI has no
RabbitMQ server), and live Stripe and Razorpay calls need real keys, so those providers are tested against a local fake.
`auth-subscription` was rebuilt in a separate piece of work, which brought its own tests.


## How to run it again

Run the "Library quality scan" workflow on this branch (Actions tab, Run workflow), or locally:

```bash
docker run -d --name sonar -p 9000:9000 sonarqube:community
mvn -B org.jacoco:jacoco-maven-plugin:0.8.13:prepare-agent verify \
  org.jacoco:jacoco-maven-plugin:0.8.13:report
mvn -B -DskipTests org.sonarsource.scanner.maven:sonar-maven-plugin:sonar \
  -Dsonar.host.url=http://localhost:9000 -Dsonar.token=<your token> -Dsonar.projectKey=tsk-auth
```

The database tests use the `TSK_TEST_*` variables listed under "Running the tests" in the README.
