# =============================================================================
# AgentShield (Project 01) Frontend — Hardened Multi-Stage Dockerfile
# Build from frontend directory:
#   docker build -t agentshield-frontend projects/01-secure-agent/frontend
# =============================================================================

FROM node:22-alpine AS builder

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY index.html tsconfig.json vite.config.ts ./
COPY src ./src

RUN npm run build

# -----------------------------------------------------------------------------
# Runtime Stage — Hardened Nginx serving static SPA with strict OWASP headers
# -----------------------------------------------------------------------------
FROM nginx:1.27-alpine AS runtime

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /app/dist /usr/share/nginx/html

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- http://127.0.0.1:80/ > /dev/null || exit 1
