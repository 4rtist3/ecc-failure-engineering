# Backend receiver/API/relayer/indexer image (lab only).
# Build context must be the repo root because the backend depends on workspace packages.
FROM node:22-bookworm
RUN corepack enable
WORKDIR /app
COPY . .
RUN corepack pnpm install --frozen-lockfile
WORKDIR /app/services/backend
EXPOSE 8080
# Override in compose: api | relayer | indexer
CMD ["pnpm", "api"]
