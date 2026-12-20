FROM tsk-auth-base:latest AS tsk-auth-deps

FROM alpine:3.21 AS build
RUN apk add --no-cache openjdk21-jdk maven
WORKDIR /app
COPY --from=tsk-auth-deps /root/.m2 /root/.m2
COPY pom.xml .
COPY src ./src
RUN mvn package -q -DskipTests

FROM alpine:3.21
RUN apk add --no-cache openjdk21-jre-headless
WORKDIR /app
COPY --from=build /app/target/*.jar app.jar
EXPOSE 8081
ENTRYPOINT ["java", "-jar", "app.jar"]
