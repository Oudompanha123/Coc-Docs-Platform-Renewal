# Coc Docs Platform backend — standalone image for hosts that build from the
# backend directory alone (Render, or the split Coc_Doc_Plaform_API repo).
#
# Same build as infra/backend.Dockerfile, but with this directory as the build
# context, so paths have no `backend/` prefix:
#
#   docker build -t cocdocs-backend backend/
#
# The port comes from $PORT (Render sets it; application.yml reads it).

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src

ENV MAVEN_OPTS="-Dmaven.wagon.http.retryHandler.count=3 \
    -Dmaven.wagon.httpconnectionManager.ttlSeconds=120 \
    -Dmaven.wagon.rto=120000"

# pom first, so dependencies are cached until the pom changes.
COPY pom.xml ./
RUN mvn -B dependency:go-offline

COPY src ./src

# Tests run in CI (they need Docker for Testcontainers), not in the image build.
RUN mvn -B -DskipTests package

# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------
FROM eclipse-temurin:21-jre-alpine AS run

RUN addgroup -S app && adduser -S -G app app

WORKDIR /app
COPY --from=build /src/target/*.jar app.jar

# Logback writes to /app/logs; the non-root user must own it or startup fails.
# /app/uploads is where uploaded files are kept (ADR-118, ADR-119).
RUN mkdir -p /app/logs /app/uploads && chown -R app:app /app

USER app

EXPOSE 8080

# Heap sized from the container's memory limit. Override JAVA_OPTS in the
# host's environment settings if the instance is very small (e.g. 512 MB).
ENV JAVA_OPTS="-XX:MaxRAMPercentage=70 -XX:+ExitOnOutOfMemoryError"

# Where uploaded files go: profile photos when no object storage is
# configured, and AX Renewal source archives (ADR-118, ADR-119). Inside the
# container this folder is lost whenever the container is recreated -- mount
# a persistent disk here, or point FILE_SERVER_PATH at one, to keep uploads.
ENV FILE_SERVER_PATH=/app/uploads

# application.yml defaults spring.profiles.active to `dev`, which is right for a
# developer's machine and wrong for a deployment: dev logs every SQL statement
# and every security decision at DEBUG (logback-spring.xml), serves Swagger UI
# publicly (DevApiDocsSecurityConfig) and overrides the Secure cookie flag
# (application-dev.yml). On a small instance the DEBUG logging alone is a large
# share of each request's CPU. Any non-dev profile name gets the base config;
# the host's own SPRING_PROFILES_ACTIVE setting still wins over this.
ENV SPRING_PROFILES_ACTIVE=prod

# exec so the JVM is pid 1 and receives SIGTERM directly. The folder is passed
# as a system property so it binds to file.server-path exactly.
ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -Dfile.server-path=\"$FILE_SERVER_PATH\" -jar /app/app.jar"]
