# ============================================================
# PMSS Event Bus - Multi-stage Docker Build
# ============================================================
# Build context: repository root (../../..)
# Usage: docker build -f infra/docker/event-bus/Dockerfile .
# ============================================================

# --- Stage 1: Build ---
FROM eclipse-temurin:21-jdk-jammy AS builder

WORKDIR /build

COPY backend/pom.xml ./backend/pom.xml
COPY backend/common/pom.xml ./backend/common/pom.xml
COPY backend/event-bus/pom.xml ./backend/event-bus/pom.xml

RUN apt-get update && \
    apt-get install -y --no-install-recommends maven && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build/backend
RUN mvn dependency:go-offline -pl common,event-bus -am \
    --batch-mode --no-transfer-progress || true

COPY backend/common/src ./common/src
COPY backend/event-bus/src ./event-bus/src

RUN mvn package -pl common,event-bus -am \
    -DskipTests \
    --batch-mode --no-transfer-progress

# --- Stage 2: Runtime ---
FROM eclipse-temurin:21-jre-jammy

LABEL maintainer="PayMedia <engineering@paymedia.lk>"
LABEL org.opencontainers.image.title="PMSS Event Bus"
LABEL org.opencontainers.image.description="PayMedia Mobile Security Suite - Event Ingestion & Routing Service"
LABEL org.opencontainers.image.vendor="PayMedia"

RUN groupadd --gid 1001 pmss && \
    useradd --uid 1001 --gid pmss --shell /bin/false --create-home pmss

RUN apt-get update && \
    apt-get install -y --no-install-recommends curl && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /build/backend/event-bus/target/*.jar app.jar

RUN chown -R pmss:pmss /app

USER pmss

ENV JAVA_OPTS="-XX:+UseContainerSupport \
    -XX:MaxRAMPercentage=75.0 \
    -XX:InitialRAMPercentage=50.0 \
    -Djava.security.egd=file:/dev/./urandom \
    -Dspring.profiles.active=docker"

EXPOSE 8082

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:8082/actuator/health || exit 1

ENTRYPOINT ["sh", "-c", "java ${JAVA_OPTS} -jar app.jar"]
