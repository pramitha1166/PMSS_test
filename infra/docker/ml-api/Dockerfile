# ============================================================
# PMSS ML API - Docker Build
# ============================================================
# Build context: repository root (../../..)
# Usage: docker build -f infra/docker/ml-api/Dockerfile .
# ============================================================

FROM python:3.12-slim AS builder

WORKDIR /build

# Install Poetry
ENV POETRY_VERSION=1.8.3 \
    POETRY_HOME="/opt/poetry" \
    POETRY_NO_INTERACTION=1 \
    POETRY_VIRTUALENVS_CREATE=true \
    POETRY_VIRTUALENVS_IN_PROJECT=true

RUN pip install --no-cache-dir "poetry==${POETRY_VERSION}"

# Copy dependency specification files
COPY ml/pyproject.toml ml/poetry.lock* ./

# Install production dependencies only
RUN poetry install --only main --no-root --no-interaction --no-ansi

# Copy source code
COPY ml/ ./

# Install the project itself
RUN poetry install --only main --no-interaction --no-ansi

# --- Stage 2: Runtime ---
FROM python:3.12-slim

LABEL maintainer="PayMedia <engineering@paymedia.lk>"
LABEL org.opencontainers.image.title="PMSS ML API"
LABEL org.opencontainers.image.description="PayMedia Mobile Security Suite - Machine Learning API Service"
LABEL org.opencontainers.image.vendor="PayMedia"

# Security: create non-root user
RUN groupadd --gid 1001 pmss && \
    useradd --uid 1001 --gid pmss --shell /bin/false --create-home pmss

# Install curl for health checks
RUN apt-get update && \
    apt-get install -y --no-install-recommends curl && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy virtual environment and source from builder
COPY --from=builder /build/.venv ./.venv
COPY --from=builder /build/pmss_ml ./pmss_ml

# Set ownership
RUN chown -R pmss:pmss /app

# Switch to non-root user
USER pmss

# Activate virtual environment
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD curl -f http://localhost:8090/health || exit 1

ENTRYPOINT ["python", "-m", "uvicorn", "pmss_ml.api:app", "--host", "0.0.0.0", "--port", "8090"]
