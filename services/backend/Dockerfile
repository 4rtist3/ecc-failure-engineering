# Backend receiver/API/relayer/indexer image (lab only). Build context = repo root (workspace packages).
#   docker build -f services/backend/Dockerfile --target runtime -t ecclab/backend .
#   docker build -f services/backend/Dockerfile --target test    -t ecclab/backend:test .
# Stages:
#   base      - node + node-gyp toolchain + corepack pnpm + the workspace manifests (cached until deps change)
#   deps      - base + FULL install (dev dependencies too): the test runner needs vitest/@types/typescript
#   prod-deps - base + PRODUCTION install only: what NODE_ENV=production actually means in the shipped image
#   test      - deps + test runner; source is BIND-MOUNTED at /src and synced into /app at run time
#   runtime   - prod-deps + baked source, non-root, runs api | relayer | indexer (no devDependencies)
FROM node:22-bookworm-slim AS base
ENV COREPACK_HOME=/opt/corepack
# pnpm-workspace.yaml `allowBuilds` makes pnpm RUN the native build scripts (keccak, bufferutil,
# utf-8-validate) instead of skipping them; node-gyp needs python3 + make + g++, which the slim base
# does not ship, so a fresh build fails with "Could not find any Python installation to use".
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ \
 && rm -rf /var/lib/apt/lists/*
RUN corepack enable && corepack prepare pnpm@11.10.0 --activate && chmod -R a+rX /opt/corepack
WORKDIR /app
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
COPY packages/crypto-vectors/package.json packages/crypto-vectors/
COPY packages/schemas/package.json packages/schemas/
COPY apps/dapp/package.json apps/dapp/
COPY services/backend/package.json services/backend/

FROM base AS deps
RUN \
    corepack pnpm install --frozen-lockfile --config.strict-dep-builds=false \
 && chown -R node:node /app

FROM base AS prod-deps
# Production dependencies only: no vitest, no @types/*, no typescript. `tsx` is a real dependency of
# this package (services/backend/package.json) because the runtime entry points are `tsx src/main/*.ts`.
# The native build scripts still run (allowBuilds), so the toolchain from `base` is still required.
RUN \
    corepack pnpm install --frozen-lockfile --prod --config.strict-dep-builds=false \
 && chown -R node:node /app

FROM deps AS test
USER node
CMD ["bash", "/src/deploy/docker/ts-tests.sh"]

FROM prod-deps AS runtime
COPY --chown=node:node packages packages
COPY --chown=node:node services/backend services/backend
USER node
WORKDIR /app/services/backend
ENV NODE_ENV=production
EXPOSE 8080
# Override in compose: api | relayer | indexer
CMD ["corepack", "pnpm", "api"]
