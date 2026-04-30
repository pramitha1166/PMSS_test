# ============================================================
# PMSS Config Service - Multi-stage Docker Build
# ============================================================
# Build context: repository root (../../..)
# Usage: docker build -f infra/docker/config-service/Dockerfile .
# ============================================================

# --- Stage 1: Build ---
FROM eclipse-temurin:21-jdk-jammy AS builder

WORKDIR /build

# Copy Maven wrapper and POM files first for dependency caching
COPY backend/pom.xml ./backend/pom.xml
COPY backend/common/pom.xml ./backend/common/pom.xml
COPY backend/config-service/pom.xml ./backend/config-service/pom.xml

# Install Maven (using wrapper or direct install)
RUN apt-get update && \
    apt-get install -y --no-install-recommends maven && \
    rm -rf /var/lib/apt/lists/*

# Download dependencies (cached layer)
WORKDIR /build/backend
RUN mvn dependency:go-offline -pl common,config-service -am \
    --batch-mode --no-transfer-progress || true

# Copy source code
COPY backend/common/src ./common/src
COPY backend/config-service/src ./config-service/src

# Build the service JAR
RUN mvn package -pl common,config-service -am \
    -DskipTests \
    --batch-mode --no-transfer-progress

# --- Stage 2: Runtime ---
FROM eclipse-temurin:21-jre-jammy

ARG SERVICE_NAME=config-service
ARG SERVICE_PORT=8081

LABEL maintainer="PayMedia <engineering@paymedia.lk>"
LABEL org.opencontainers.image.title="PMSS Config Service"
LABEL org.opencontainers.image.description="PayMedia Mobile Security Suite - Configuration & Policy Service"
LABEL org.opencontainers.image.vendor="PayMedia"

# Security: create non-root user
RUN groupadd --gid 1001 pmss && \
    useradd --uid 1001 --gid pmss --shell /bin/false --create-home pmss

# Install curl for health checks
RUN apt-get update && \
    apt-get install -y --no-install-recommends curl && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy the built JAR
COPY --from=builder /build/backend/config-service/target/*.jar app.jar

# Set ownership
RUN chown -R pmss:pmss /app

# Switch to non-root user
USER pmss

# JVM tuning for containers
ENV JAVA_OPTS="-XX:+UseContainerSupport \
    -XX:MaxRAMPercentage=75.0 \
    -XX:InitialRAMPercentage=50.0 \
    -Djava.security.egd=file:/dev/./urandom \
    -Dspring.profiles.active=docker"

EXPOSE ${SERVICE_PORT}

# Health check via Spring Boot Actuator
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:${SERVICE_PORT}/actuator/health || exit 1

ENTRYPOINT ["sh", "-c", "java ${JAVA_OPTS} -jar app.jar"]
