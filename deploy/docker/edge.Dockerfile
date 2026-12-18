# HTTPS edge (ecclab/edge): DApp static build + nginx reverse proxy for /api.
# Build context: repo root.   docker build -f deploy/docker/edge.Dockerfile -t ecclab/edge .
# Certs are NOT baked in: mount deploy/certs (edge.crt/edge.key) at /etc/nginx/certs.
FROM node:22-bookworm-slim AS build
# node-gyp toolchain for the native deps allowed by pnpm-workspace.yaml `allowBuilds`
# (bufferutil / utf-8-validate / keccak); the slim base ships no python3/make/g++.
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ \
 && rm -rf /var/lib/apt/lists/*
RUN corepack enable
WORKDIR /app
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
COPY packages/crypto-vectors/package.json packages/crypto-vectors/
COPY packages/schemas/package.json packages/schemas/
COPY apps/dapp/package.json apps/dapp/
RUN \
    corepack pnpm install --frozen-lockfile --config.strict-dep-builds=false --filter @ecclab/dapp...
COPY packages packages
COPY apps/dapp apps/dapp
ARG VITE_BACKEND_URL=/api
ENV VITE_BACKEND_URL=$VITE_BACKEND_URL
RUN corepack pnpm --filter @ecclab/dapp build

FROM nginx:1.27-alpine
COPY deploy/nginx/edge.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/apps/dapp/dist /usr/share/nginx/html
EXPOSE 8443
