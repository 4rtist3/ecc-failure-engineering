# Task 2 report: images + in-container `make test`

## Delivered
- deploy/docker/lab.Dockerfile (python:3.12-slim-bookworm, build-essential, gmp/mpfr, procps, uv, `uv sync --frozen --no-install-project` into /opt/venv, non-root)
- deploy/docker/foundry.Dockerfile (foundry-rs/foundry base, ENTRYPOINT cleared, solc 0.8.28 pre-fetched into /home/forge/.svm)
- deploy/docker/edge.Dockerfile (node build of DApp with VITE_BACKEND_URL=/api, then nginx:1.27-alpine + deploy/nginx/edge.conf; certs mounted, not baked)
- services/backend/Dockerfile: stages deps / test / runtime; runtime is `USER node`; test stage is `ecclab/backend:test`
- deploy/docker/ts-tests.sh (runs in test image), services/backend/vitest.nolive.config.ts (test/unit only)
- .dockerignore rewritten (old one excluded `contracts`; now excludes node_modules, runtime, runs, deploy/certs, .env*, .git, .venv, .superpowers ...)
- Makefile: `images`, `image-*`, `images-ensure`, `sol-libs`, `test-py-c`, `test-sol-c`, `test-ts-c`; `test` = those three; old host path kept as `test-host`
- ci.yml: new `containers` job (`make images && make test`), `lab` job needs it and runs `make test-host` + `make test-backend` + smoke as before

## R5 compliance
Tests bind-mount the worktree (`-v $PWD:/w`; TS: `-v $PWD:/src:ro` then synced into the image's /app which holds baked node_modules). No code is baked for tests; second `make images` took ~4s (all cached).

## Real results (aarch64 host, docker 29.1.3, legacy builder, no buildx)
- Builds: lab ~2 min first time, foundry, backend test+runtime, edge all succeeded.
- pytest fast set: 366 passed; `-m slow lab/tests tests/integration`: 5 passed (no chain/DB needed).
- forge test: passed (61 files compiled with solc 0.8.28; -q prints nothing on success).
- TS: packages tests, DApp vitest 27 files / 132 tests passed, DApp typecheck clean, backend test/unit 4 files / 32 tests passed.
- Final full `make images && make test`: exit 0 in 3m33s (images step cached, 4s).

## Findings / concerns
- Host has no docker-group access; Makefile `DOCKER` auto-falls back to `sudo docker`. `make` was not installed on the host (I installed it with apt).
- Backend suites other than test/unit (api, relayer, indexer, db, e2e, history, limits, reconcile, review-fixes, keys, orders, faults-live) need live anvil (globalSetup runs scripts/chain/reset.sh) + Postgres. Deliberately excluded per R2; `make test-backend` remains for the later compose task.
- Docker needed `--init` (zombie reaping) for lab/test_process_helpers and procps in the lab image (`pgrep`).
- pnpm 11 fails image installs on ignored build scripts despite `onlyBuiltDependencies`; used `--config.strict-dep-builds=false` (esbuild uses prebuilt binaries; keccak falls back to JS). No buildx here, so no BuildKit cache mounts were used; amd64 build not run, but only multi-arch bases are used (uv image tag `ghcr.io/astral-sh/uv:0.8`, which is multi-arch).
- forge needs submodules populated on host: `sol-libs` target runs `git submodule update --init --recursive` (needs network once). I initialised them in this worktree.
- Containers run pytest/forge as the host uid so files in runs/ and contracts/out stay user-owned.
- docker-compose.test.yml from the brief was not created: compose integration is out of scope (R2).
- Edge nginx still runs master as root (stock nginx:alpine); backend runtime and lab/test images are non-root.
