# Builds all tsk-auth modules from source and installs them into /root/.m2.
# Backend and gateway Dockerfiles COPY --from this image to get the artifacts
# without needing to rebuild tsk-auth themselves.
FROM alpine:3.21
RUN apk add --no-cache openjdk21-jdk maven
WORKDIR /tsk-auth
COPY pom.xml .
COPY auth-core/                auth-core/
COPY auth-token/               auth-token/
COPY auth-adapter-jpa/         auth-adapter-jpa/
COPY auth-adapter-mongo/       auth-adapter-mongo/
COPY auth-spring/              auth-spring/
COPY auth-cache/               auth-cache/
COPY auth-autoconfigure/       auth-autoconfigure/
COPY auth-spring-boot-starter/ auth-spring-boot-starter/
COPY auth-provider-credential/ auth-provider-credential/
COPY auth-provider-oauth2/     auth-provider-oauth2/
COPY auth-provider-totp/       auth-provider-totp/
COPY auth-provider-m2m/        auth-provider-m2m/
COPY auth-provider-oidc/       auth-provider-oidc/
COPY auth-provider-sms/        auth-provider-sms/
COPY auth-provider-webauthn/   auth-provider-webauthn/
COPY tsk-email/                tsk-email/
COPY auth-mailer/              auth-mailer/
COPY auth-gateway/             auth-gateway/
COPY auth-kafka-producer/      auth-kafka-producer/
COPY auth-notifications/       auth-notifications/
COPY auth-subscription/        auth-subscription/
COPY auth-downstream/          auth-downstream/
# -DskipTests: this image only exists to install artifacts into /root/.m2 for the
# service builds. The suite runs on the host/CI; the embedded-Mongo tests can't run
# here anyway (flapdoodle's mongod needs glibc, this base is musl/Alpine).
RUN mvn install -q -DskipTests
