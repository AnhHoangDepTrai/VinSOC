# =============================================================================
# AIGuard SOC (Project 02) Backend — Hardened Multi-Stage Dockerfile
# Build from monorepo root:
#   docker build -f projects/02-aiguard-soc/backend/Dockerfile -t aiguard-soc-backend .
# =============================================================================

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY packages/shared-schemas /build/packages/shared-schemas
COPY projects/02-aiguard-soc/backend/requirements.txt /build/requirements.txt

RUN pip install --upgrade pip \
    && pip install -r /build/requirements.txt \
    && pip install /build/packages/shared-schemas

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

RUN groupadd --gid 10002 aiguardsoc \
    && useradd --uid 10002 --gid 10002 --shell /usr/sbin/nologin --create-home aiguardsoc

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY projects/02-aiguard-soc/backend/app /app/app
COPY projects/02-aiguard-soc/backend/knowledge_base /app/knowledge_base

RUN chown -R aiguardsoc:aiguardsoc /app

USER aiguardsoc

EXPOSE 8002

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8002/health', timeout=3)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8002", "--no-server-header"]
