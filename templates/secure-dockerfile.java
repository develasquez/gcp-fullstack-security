# syntax=docker/dockerfile:1.7
# ==============================================================================
# Hardened Multi-Stage Distroless Non-Root Dockerfile for Java (Spring Boot) on GCP
# Security controls:
# - Multi-stage build (no JDK compiler, Maven/Gradle, or shell in runtime image)
# - Distroless Java 21 non-root runtime (UID 65532, zero bash/sh/curl/wget)
# - Container-aware JVM memory limits & explicit non-root execution
# - Zero secrets baked into layers or application.properties
# ==============================================================================

# --- Stage 1: Build Artifact ---
FROM maven:3.9-eclipse-temurin-21-alpine AS builder
WORKDIR /workspace

COPY pom.xml ./
RUN mvn -B -q dependency:go-offline

COPY src ./src
RUN mvn -B -DskipTests package && \
    cp target/*.jar /workspace/app.jar

# --- Stage 2: Minimal Non-Root Distroless JVM Runtime ---
FROM gcr.io/distroless/java21-debian12:nonroot AS runtime
WORKDIR /app

COPY --from=builder --chown=nonroot:nonroot /workspace/app.jar /app/app.jar

USER nonroot
EXPOSE 8080

ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75.0", "-XX:+UseContainerSupport", "-Djava.security.egd=file:/dev/./urandom", "-jar", "/app/app.jar"]
