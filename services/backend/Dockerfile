# Backend receiver/API/relayer/indexer image (lab only). Build context = repo root (workspace packages).
#   docker build -f services/backend/Dockerfile --target runtime -t ecclab/backend .
#   docker build -f services/backend/Dockerfile --target test    -t ecclab/backend:test .
# Stages:
#   deps    - pnpm workspace install from manifests + lockfile only (cached until deps change)
#   test    - deps + test runner; source is BIND-MOUNTED at /src and synced into /app at run time
#   runtime - deps + baked source, non-root, runs api | relayer | indexer
FROM node:22-bookworm-slim AS deps
ENV COREPACK_HOME=/opt/corepack
RUN corepack enable && corepack prepare pnpm@11.10.0 --activate && chmod -R a+rX /opt/corepack
WORKDIR /app
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
COPY packages/crypto-vectors/package.json packages/crypto-vectors/
COPY packages/schemas/package.json packages/schemas/
COPY apps/dapp/package.json apps/dapp/
COPY services/backend/package.json services/backend/
RUN \
    corepack pnpm install --frozen-lockfile --config.strict-dep-builds=false \
 && chown -R node:node /app

FROM deps AS test
USER node
CMD ["bash", "/src/deploy/docker/ts-tests.sh"]

FROM deps AS runtime
COPY --chown=node:node packages packages
COPY --chown=node:node services/backend services/backend
USER node
WORKDIR /app/services/backend
ENV NODE_ENV=production
EXPOSE 8080
# Override in compose: api | relayer | indexer
CMD ["corepack", "pnpm", "api"]
