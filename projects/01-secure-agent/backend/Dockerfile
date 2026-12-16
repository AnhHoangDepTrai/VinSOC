# =============================================================================
# AgentShield (Project 01) Backend — Hardened Multi-Stage Dockerfile
# Build from monorepo root:
#   docker build -f projects/01-secure-agent/backend/Dockerfile -t agentshield-backend .
# =============================================================================

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

# Tạo virtual environment cô lập để copy sạch sang runtime stage (không mang theo compiler/build tools)
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY packages/shared-schemas /build/packages/shared-schemas
COPY projects/01-secure-agent/backend/requirements.txt /build/requirements.txt

RUN pip install --upgrade pip \
    && pip install -r /build/requirements.txt \
    && pip install /build/packages/shared-schemas

# -----------------------------------------------------------------------------
# Runtime Stage — Minimal, Non-Root (UID 10001)
# -----------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

# Tạo người dùng phi đặc quyền (Least Privilege)
RUN groupadd --gid 10001 agentshield \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home agentshield

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY projects/01-secure-agent/backend/app /app/app

# Tạo thư mục jail cho file_reader thuộc sở hữu user phi đặc quyền
RUN mkdir -p /app/sandbox_docs && chown -R agentshield:agentshield /app

USER agentshield

EXPOSE 8001

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/health', timeout=3)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001", "--no-server-header"]
