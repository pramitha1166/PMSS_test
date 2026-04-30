# ============================================================
# PMSS RAT Signature Updater - Multi-stage Docker Build
# ============================================================
# Build context: repository root (../../..)
# Usage: docker build -f infra/docker/rat-signature-updater/Dockerfile .
# ============================================================

# --- Stage 1: Build ---
FROM eclipse-temurin:21-jdk-jammy AS builder

WORKDIR /build

COPY backend/pom.xml ./backend/pom.xml
COPY backend/common/pom.xml ./backend/common/pom.xml
COPY backend/rat-signature-updater/pom.xml ./backend/rat-signature-updater/pom.xml

RUN apt-get update && \
    apt-get install -y --no-install-recommends maven && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build/backend
RUN mvn dependency:go-offline -pl common,rat-signature-updater -am \
    --batch-mode --no-transfer-progress || true

COPY backend/common/src ./common/src
COPY backend/rat-signature-updater/src ./rat-signature-updater/src

RUN mvn package -pl common,rat-signature-updater -am \
    -DskipTests \
    --batch-mode --no-transfer-progress

# --- Stage 2: Runtime ---
FROM eclipse-temurin:21-jre-jammy

LABEL maintainer="PayMedia <engineering@paymedia.lk>"
LABEL org.opencontainers.image.title="PMSS RAT Signature Updater"
LABEL org.opencontainers.image.description="PayMedia Mobile Security Suite - RAT Signature Update Service"
LABEL org.opencontainers.image.vendor="PayMedia"

RUN groupadd --gid 1001 pmss && \
    useradd --uid 1001 --gid pmss --shell /bin/false --create-home pmss

RUN apt-get update && \
    apt-get install -y --no-install-recommends curl && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /build/backend/rat-signature-updater/target/*.jar app.jar

RUN chown -R pmss:pmss /app

USER pmss

ENV JAVA_OPTS="-XX:+UseContainerSupport \
    -XX:MaxRAMPercentage=75.0 \
    -XX:InitialRAMPercentage=50.0 \
    -Djava.security.egd=file:/dev/./urandom \
    -Dspring.profiles.active=docker"

EXPOSE 8087

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:8087/actuator/health || exit 1

ENTRYPOINT ["sh", "-c", "java ${JAVA_OPTS} -jar app.jar"]
