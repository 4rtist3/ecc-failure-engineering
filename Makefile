.PHONY: images image-lab image-foundry image-backend image-edge image-openssl images-ensure track-f-openssl sol-libs test test-py-c test-sol-c test-ts-c test-host doctor test-ts test-py test-sol test-slow test-m4 test-m5 test-m6 test-dapp test-m7 test-m8 test-m9 test-eplus test-dapp-e2e test-stack-e2e test-all chain-down chain-reset test-chain db-up db-down test-backend test-backend-smoke chain-up seed-secrets certs doc-figures compose-env print-compose lab-config lab-up lab-down lab-logs verify-images seed-demo smoke lab-switch cycle run-track report reset-demo dashboard corpus-d2-perf guard-mutation reference-probes

doctor:
	@bash scripts/doctor/doctor.sh

# ---- Containerised suite (the default `make test`) -----------------------------
# Images bake toolchain + locked deps only; the worktree is BIND-MOUNTED at run time, so editing code never
# requires a rebuild. `DOCKER` falls back to `sudo docker` when the user is not in the docker group.
DOCKER ?= $(shell docker info >/dev/null 2>&1 && echo docker || echo sudo docker)
# Exported so the scripts the recipes call resolve the SAME docker command as make does: guard_mutation_harness.py,
# reference_table_probes.py, clean-rebuild.sh and image-digests.sh all read $DOCKER and each had its own default
# (`sudo -n docker` / `sudo docker` / `docker`), so an operator in the docker group whose sudo needs a password saw
# every self-check reported as "broken" for a reason that had nothing to do with the tree.
export DOCKER
# uid:gid of the INVOKING user (sudo sets SUDO_UID/SUDO_GID): under `sudo make` the containers still run as the
# operator, not as root, so they match the 0700 secret dirs. `OWN` hands root-created files back to them.
UIDGID := $(or $(SUDO_UID),$(shell id -u)):$(or $(SUDO_GID),$(shell id -g))
COMPOSE_UID := $(firstword $(subst :, ,$(UIDGID)))
COMPOSE_GID := $(lastword $(subst :, ,$(UIDGID)))
OWN := $(if $(SUDO_UID),chown $(SUDO_UID):$(SUDO_GID),true)

images: image-lab image-foundry image-backend image-edge

image-lab:
	$(DOCKER) build -f deploy/docker/lab.Dockerfile -t ecclab/lab .

image-foundry:
	$(DOCKER) build -f deploy/docker/foundry.Dockerfile -t ecclab/foundry .

image-backend:
	$(DOCKER) build -f services/backend/Dockerfile --target test -t ecclab/backend:test .
	$(DOCKER) build -f services/backend/Dockerfile --target runtime -t ecclab/backend .

image-edge:
	$(DOCKER) build -f deploy/docker/edge.Dockerfile -t ecclab/edge .

# Not part of `images` (not needed by `make test`): the Track F OpenSSL pair, 3.0.15 + 3.0.16 from the
# sha256-pinned official tarballs (slow first build). `make track-f-openssl` builds it on demand.
image-openssl:
	$(DOCKER) build -f deploy/docker/openssl.Dockerfile -t ecclab/openssl .

# Track F, real OpenSSL ECDSA-sign timing (CVE-2024-13176), DETECTION LEVEL inside ecclab/openssl:
# writes the committed record quoted by docs/experiments/track-f.md. A null result stays null.
track-f-openssl: image-openssl
	$(DOCKER) run --rm --init --user $(UIDGID) -e PYTHONPATH=/w -v "$(CURDIR)":/w -w /w ecclab/openssl \
	    python -m lab.track_f.openssl_record --iters $(OPENSSL_ITERS)

# D2 `cpu_cycles` (perf_event_open(PERF_COUNT_HW_CPU_CYCLES)) needs CAP_PERFMON, and Docker only makes that
# capability effective for root inside the container: the measurement runs as `--user 0:0 --cap-add PERFMON`
# (an unprivileged user gets EACCES even with the capability). Without it the column stays null with the
# verbatim EPERM reason — the benchmark never estimates it. Root writes the TRACKED corpus file and
# runtime/d2, so the recipe hands both back to the invoking user: left root-owned, the next non-root
# regeneration fails with EACCES.
corpus-d2-perf: images-ensure
	$(DOCKER) run --rm --user 0:0 --cap-add PERFMON -v "$(CURDIR)":/w -w /w ecclab/lab python -m lab.corpus.d2_benchmark
	$(DOCKER) run --rm --user 0:0 -v "$(CURDIR)":/w -w /w ecclab/lab chown -R $(UIDGID) /w/data/public-corpus/D2 /w/runtime/d2

# Build only what is missing (cached layers make a rebuild cheap, but never rebuild per code change).
images-ensure:
	@for i in ecclab/lab ecclab/foundry ecclab/backend:test; do \
	  $(DOCKER) image inspect $$i >/dev/null 2>&1 || { echo "missing $$i -> make images"; $(MAKE) images || exit 1; break; }; \
	done

# Foundry libs are git submodules; the container cannot fetch them, so make sure they exist on the host.
sol-libs:
	@test -f contracts/lib/forge-std/src/Test.sol -a -d contracts/lib/openzeppelin-contracts/contracts \
	  || git submodule update --init --recursive

# KNOWN LIMITATION (independent review 14B-83, deferred): the host-side container commands in this file bind-mount
# the WHOLE worktree at /w, so a container that runs attack code (`make test-py-c`, `make run-track`, `make cycle`)
# can read runtime/secrets/** and deploy/certs/edge.key. The compose lab-runner mounts only the paths it needs
# (deploy/compose/stack.yml) and CI uses the same narrow list (.github/workflows/ci.yml); narrowing these targets
# means enumerating every path each suite reads, so it is a separate change, not a mechanical one. Until then: run
# them on a lab host, never on a machine whose runtime/secrets holds anything you care about.
# pytest fast set + slow research tests (no chain/DB needed). The mounted tree is read-write: runs/ is written.
test-py-c: images-ensure
	$(DOCKER) run --rm --init --user $(UIDGID) -v "$(CURDIR)":/w -w /w ecclab/lab pytest -q lab/tests
	$(DOCKER) run --rm --init --user $(UIDGID) -v "$(CURDIR)":/w -w /w ecclab/lab pytest -q -m slow lab/tests tests/integration

test-sol-c: images-ensure sol-libs
	$(DOCKER) run --rm --init --user $(UIDGID) -e HOME=/home/forge -v "$(CURDIR)":/w -w /w/contracts ecclab/foundry forge test -q

# DApp vitest + typecheck + packages + infra-free backend vitest. Source is read-only at /src (synced into the image's /app).
test-ts-c: images-ensure
	$(DOCKER) run --rm --init -v "$(CURDIR)":/src:ro ecclab/backend:test

test: test-py-c test-sol-c test-ts-c

# Host (non-container) variants, kept for developers with the toolchain installed.
test-host: test-ts test-py test-sol

# `test` chạy trong container, không cần anvil/Postgres. Backend live (chain + DB) nằm ở test-backend
# (sẽ chuyển sang compose ở task sau); `test-all` = test + test-backend.
test-all: test test-backend

test-ts:
	pnpm -r --filter '!@ecclab/backend' --if-present test

test-py:
	uv run pytest -q

test-sol:
	cd contracts && forge test -q

test-slow:
	uv run pytest -q -m slow lab/tests tests/integration

test-m5:
	uv run pytest -q lab/tests/test_invalid_curve.py lab/tests/test_baseline_b.py lab/tests/test_track_d_generator.py lab/tests/test_track_d_oracle.py lab/tests/test_oracle_runner.py lab/tests/test_track_d_solver.py lab/tests/test_track_d_experiments.py lab/tests/test_secp256k1.py lab/tests/test_track_g_mutations.py lab/tests/test_track_g_adapters.py lab/tests/test_track_g_experiments.py
	cd contracts && forge test --match-path 'test/trackg/*' -q

test-m6:
	uv run pytest -q lab/tests/test_hnp_core.py lab/tests/test_stats.py lab/tests/test_baseline_c.py lab/tests/test_track_e_generator.py lab/tests/test_track_e_solver.py lab/tests/test_track_e_evaluator.py lab/tests/test_track_e_experiments.py lab/tests/test_track_e_fixed.py

test-dapp:
	pnpm --filter @ecclab/dapp test
	pnpm --filter @ecclab/dapp typecheck

test-m4: test-dapp

test-m7:
	uv run pytest -q lab/tests/test_track_f_env.py lab/tests/test_track_f_collector.py lab/tests/test_track_f_controls.py lab/tests/test_track_f_collect_run.py lab/tests/test_stats_f.py lab/tests/test_track_f_analysis.py lab/tests/test_track_f_translator.py lab/tests/test_track_f_fixed.py

test-m8:
	uv run pytest -q lab/tests/test_corpus_registry.py lab/tests/test_cve_dossier.py lab/tests/test_cve_repro_logic.py lab/tests/test_cve_run_h.py

test-m9:
	uv run pytest -q lab/tests/test_portfolio.py lab/tests/test_dashboard.py lab/tests/test_ops_config.py lab/tests/test_backup.py lab/tests/test_before_after.py lab/tests/test_thesis.py lab/tests/test_demo_script.py

test-eplus:
	uv run pytest -q lab/tests/test_lattice.py lab/tests/test_leak_models.py lab/tests/test_linear_nonce.py lab/tests/test_eplus_integration.py

test-dapp-e2e:
	@bash scripts/e2e/dapp.sh

# U07 in-stack: the same DApp client flow, but driven INSIDE the running compose stack and through the published
# HTTPS edge (scripts/e2e/stack.sh). Needs `make lab-up PROFILE=<p>` to be up; the host needs no foundry/psql.
test-stack-e2e:
	@PROFILE=$(PROFILE) EDGE_PORT=$(or $(EDGE_PORT),8443) bash scripts/e2e/stack.sh

chain-down:
	@bash scripts/chain/down.sh

chain-reset: sol-libs
	@bash scripts/chain/reset.sh

test-chain: sol-libs
	@bash scripts/chain/smoke.sh

db-up:
	$(DOCKER) compose -p ecclab -f deploy/compose/db.yml -f deploy/compose/db.dev.yml up -d --wait

db-down:
	$(DOCKER) compose -p ecclab -f deploy/compose/db.yml -f deploy/compose/db.dev.yml down

test-backend:
	pnpm --filter @ecclab/backend test

test-backend-smoke:
	@bash scripts/backend/smoke.sh

# ---- Proposal 7.11 operator contract -----------------------------------------
# PROFILE = deployment profile (standard|fixed|D_missing_validation|E_nonce_bias|F_vulnerable_build|G_weak_policy).
# TRACK = D|E|F|G (`make cycle` picks the matching fault profile itself). One control off per profile.
# (LAB_RPC_URL is only for host-side tooling; the compose services talk to http://chain:8545 on the rpc network.)
#   make lab-up PROFILE=standard      (chain + deployer + api + relayer + indexer + db + lab-runner + dashboard
#                                      + HTTPS edge :8443; anvil runs in the stack, reachable only on the rpc network)
# (`make chain-up` = host anvil for host-side dev/tests only; the compose stack does not use it.)
PROFILE ?= standard
PROFILES_OK := standard fixed D_missing_validation E_nonce_bias F_vulnerable_build G_weak_policy
ifeq ($(filter $(PROFILE),$(PROFILES_OK)),)
$(error PROFILE must be one of: $(PROFILES_OK); got "$(PROFILE)")
endif
TRACK ?= D
TRACKS_OK := D E F G
ifeq ($(filter $(TRACK),$(TRACKS_OK)),)
$(error TRACK must be one of: $(TRACKS_OK); got "$(TRACK)")
endif
OPENSSL_ITERS ?= 3000   # make track-f-openssl: signatures timed per OpenSSL build
RUN_ID ?=
# ONE stack (deploy/compose/stack.yml) parameterised by SWAP_PROFILE; COMPOSE_PROJECT_NAME scopes containers,
# networks and volumes per profile (no compose --profile, no -p). The same env feeds ${SWAP_PROFILE} in the YAML.
export SWAP_PROFILE = $(PROFILE)
# compose project names must be lowercase
export COMPOSE_PROJECT_NAME = ecclab-$(shell echo $(PROFILE) | tr A-Z a-z)
export UIDGID
export GIT_COMMIT ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
# EDGE_PORT is read by a RECIPE, not by make: scripts/ops/lab-switch.sh healthchecks
# https://127.0.0.1:${EDGE_PORT:-8443}, so `make lab-switch EDGE_PORT=9443` would probe the wrong port unless the
# variable is exported into the recipe environment (an unset port exports empty → the `:-8443` default applies).
export EDGE_PORT
# sudo resets the environment, so nothing reaches compose through it when DOCKER falls back to `sudo docker`:
# the project name goes on the command line and the interpolation values through an env file (compose-env,
# refreshed before every compose call). Same values on the `docker` path (the shell env wins, and agrees).
COMPOSE_ENV := $(CURDIR)/runtime/compose.env
COMPOSE = $(DOCKER) compose --project-name '$(COMPOSE_PROJECT_NAME)' --env-file '$(COMPOSE_ENV)' \
           -f deploy/compose/db.yml -f deploy/compose/stack.yml -f deploy/compose/edge.yml

compose-env:
	@mkdir -p runtime
	@printf 'SWAP_PROFILE=%s\nCOMPOSE_PROJECT_NAME=%s\nUIDGID=%s\nUID=%s\nGID=%s\nGIT_COMMIT=%s\nEDGE_PORT=%s\nEDGE_BIND=%s\n' \
	    '$(PROFILE)' '$(COMPOSE_PROJECT_NAME)' '$(UIDGID)' '$(COMPOSE_UID)' '$(COMPOSE_GID)' '$(GIT_COMMIT)' '$(EDGE_PORT)' '$(EDGE_BIND)' > $(COMPOSE_ENV)
	@$(OWN) runtime $(COMPOSE_ENV)

# For scripts that must call compose with exactly the operator contract above (scripts/ops/lab-switch.sh).
# Printed for `eval` (lab-switch.sh, CI). The words are re-quoted by bash's `printf %q` — a target-specific SHELL,
# because /bin/sh's printf has no %q — so the project name and the env-file path survive a checkout path with a
# space; a plain `echo $(COMPOSE)` let the shell strip the quotes and the consumer's `eval` then split the path.
print-compose: SHELL := /bin/bash
print-compose: compose-env
	@printf '%q ' $(COMPOSE); echo

chain-up:
	@ANVIL_HOST=$(ANVIL_HOST) bash scripts/chain/up.sh

seed-secrets:
	@bash scripts/ops/seed-secrets.sh $(PROFILE)

# Lab-only self-signed certificate for the HTTPS edge. deploy/certs/ is git-ignored and edge.yml mounts ../certs, so
# on a fresh clone `make lab-up` would build the whole stack and only then fail to start nginx. Never for production.
certs:
	@test -f deploy/certs/edge.crt -a -f deploy/certs/edge.key || bash scripts/ops/gen-certs.sh

lab-config: compose-env
	@$(COMPOSE) config -q && echo "compose config OK ($(PROFILE))"

# images-ensure FIRST: chain/deployer (ecclab/foundry) and lab-runner/dashboard (ecclab/lab) carry no `build:` key in
# stack.yml, so on a clean checkout compose would try to PULL them and die with "pull access denied" after every
# service that does have a build key had already been built.
lab-up: images-ensure certs seed-secrets sol-libs lab-config
	# the lab evidence bundle directory must exist and belong to the operator BEFORE compose mounts it (see edge.yml)
	@mkdir -p apps/dapp/public/lab && $(OWN) apps/dapp/public/lab
	# runs/ is bind-mounted read-write into lab-runner (stack.yml) and read-only into dashboard: Docker would create a
	# missing source as root:root, and the non-root lab-runner could then not write a single run. Only the placeholder
	# `runs/.gitkeep` is tracked (`runs/*` is ignored), so a clone that never ran anything has an EMPTY runs/ — this
	# mkdir creates it when it is missing and repairs ownership after a `sudo make lab-up`.
	@mkdir -p runs && $(OWN) runs
	# build FIRST, then read image ids: the manifest must attest to the image that actually runs, not a previous build
	$(COMPOSE) build
	# The digests must reach compose through the env FILE: when DOCKER falls back to `sudo docker`, sudo resets the
	# environment, so `export`ed shell values are dropped and lab-runner would record empty image provenance.
	# NO `--build` here: api/relayer/indexer share one image, so `--build` would rebuild it once per service AFTER the
	# pins were read, and every build of this Dockerfile yields a different image id — the pins would then describe an
	# image nobody runs and `make verify-images` would report DRIFT straight after `make lab-up`. The build already
	# happened above; `up` must reuse exactly the image that was just pinned.
	@DOCKER='$(DOCKER)' bash scripts/ops/image-digests.sh | sed 's/^export //' > runtime/image-pins.env; \
	  cat runtime/image-pins.env >> $(COMPOSE_ENV); $(COMPOSE) up -d --wait
	# `up -d --wait` returns 0 even when a service crash-loops: it samples "running" for a few hundred ms, and a
	# container under `restart: unless-stopped` is running that often. The real state is asserted here — every
	# expected service up, nothing restarting, and the published edge answering /api/health/live (2026-12-20).
	@DOCKER='$(DOCKER)' EDGE_PORT='$(EDGE_PORT)' EDGE_BIND='$(EDGE_BIND)' \
	  bash scripts/ops/assert-stack-up.sh '$(COMPOSE_PROJECT_NAME)' $$($(COMPOSE) config --services | tr '\n' ' ')
	# Fail loudly, at up time, if the running containers are not the pinned images (a rebuild outside `make lab-up`).
	@$(MAKE) --no-print-directory verify-images
	@echo "profile=$(PROFILE) up. DApp+API: https://127.0.0.1:$(or $(EDGE_PORT),8443)  (build the DApp with VITE_BACKEND_URL=/api)"
	@mkdir -p runtime && printf '%s\n' '$(PROFILE)' > runtime/current-profile && $(OWN) runtime/current-profile

lab-down: compose-env
	$(COMPOSE) down

# Sequential switch (P7.4/7.10): export old evidence -> down -> clean chain -> up new -> healthcheck -> print control.
lab-switch:
	@bash scripts/ops/lab-switch.sh $(PROFILE)

lab-logs: compose-env
	$(COMPOSE) logs -f

# Image provenance (review L12 "pin tag không digest"). A locally built image has no registry digest to pin by
# tag, so `make lab-up` records the CONTENT digest (image id) of every lab image in runtime/image-pins.env and
# forwards it to lab-runner, which writes it into the run manifest. This target proves the containers that are
# running NOW are still those images — a rebuild after the last `lab-up` shows up as DRIFT instead of silently
# putting a different image behind an old manifest.
# The four services whose digest reaches the run manifest keep the `DOCKER_IMAGE_DIGEST_*` names; the other four
# (edge — the only published interface — plus chain, deployer, dashboard) are pinned as `DOCKER_IMAGE_PIN_*`:
# verified here, deliberately NOT forwarded to lab-runner, so the manifest keeps exactly the shape it had.
# Container ids come from `compose ps -aq <svc>`, not from a name template, so a `container_name:` override or a
# compose version with a different separator cannot turn every service into a false DRIFT.
# The pin key is `<prefix>_<SERVICE>` and the underscore is part of it: `api` -> `DOCKER_IMAGE_DIGEST_API`,
# `lab-runner` -> `DOCKER_IMAGE_DIGEST_LAB_RUNNER`, exactly the names `image-digests.sh` writes. Joining the two
# halves without it makes every `sed` lookup miss and every service report "no recorded digest"; the functional
# test `test_verify_images_recipe_resolves_every_pin_key` runs this recipe against a stub and would go red.
# The `|| true` on the `sed` matters too: the pin file is generated, so a clean clone that never ran `lab-up` has
# none, and under `set -e` a failing `sed` inside `$( )` aborts the whole recipe with exit 2 and NO output — the
# one case an operator most needs the message for ("no recorded digest (run make lab-up)").
verify-images:
	@set -e; ok=1; \
	for pair in api:DOCKER_IMAGE_DIGEST relayer:DOCKER_IMAGE_DIGEST indexer:DOCKER_IMAGE_DIGEST \
	            lab-runner:DOCKER_IMAGE_DIGEST edge:DOCKER_IMAGE_PIN chain:DOCKER_IMAGE_PIN \
	            deployer:DOCKER_IMAGE_PIN dashboard:DOCKER_IMAGE_PIN; do \
	  svc="$${pair%%:*}"; key="$${pair#*:}"; \
	  key="$${key}_$$(printf '%s' "$$svc" | tr 'a-z-' 'A-Z_')"; \
	  want=$$(sed -n "s/^$$key=//p" runtime/image-pins.env 2>/dev/null || true); \
	  cid=$$($(COMPOSE) ps -aq "$$svc" 2>/dev/null | head -n1); \
	  got=$$([ -n "$$cid" ] && $(DOCKER) inspect --format '{{.Image}}' "$$cid" 2>/dev/null || echo missing); \
	  if [ -z "$$want" ]; then echo "$$svc: no recorded digest (run make lab-up)"; ok=0; \
	  elif [ "$$want" = "$$got" ]; then echo "$$svc: OK $$got"; \
	  else echo "$$svc: DRIFT recorded=$$want running=$$got"; ok=0; fi; \
	done; \
	if [ $$ok -eq 1 ]; then echo "image provenance OK"; else echo "image provenance MISMATCH" >&2; exit 1; fi

# Fresh chain: deploy + seed (Alice = anvil #1, relayer = anvil #2, pool 100k/200k).
seed-demo: sol-libs
	@bash scripts/chain/reset.sh

smoke: sol-libs
	@bash scripts/chain/smoke.sh

# Một lệnh cho vòng lặp đề bài: tấn công bản lỗi → đổi parameter → tấn công lại (phải thất bại).
# Tham số lỗi nằm ở deploy/profiles/<profile>.yaml; tấn công giữ nguyên ở cả hai lần.
#
# Lab Python chạy trong image ecclab/lab (cùng môi trường sinh artifact đã commit: ECCLAB_IMAGE=lab, fpylll/cysignals
# đã cài sẵn). Host venv có thể thiếu fpylll/cysignals — hai gói này cần toolchain C để build — nên `uv run` không
# phải lúc nào cũng dùng được. HOST_PY=1 chạy lại đúng các entry point đó bằng toolchain host (uv).
# Values are passed EXPLICITLY (never `-e VAR`): `sudo docker` resets the environment, so a passthrough would be empty.
LAB_RUN = $(DOCKER) run --rm --init --user $(UIDGID) -v "$(CURDIR)":/w -w /w
LAB_ENV = -e GIT_COMMIT="$(GIT_COMMIT)" \
          -e DOCKER_IMAGE_DIGEST_API="$$DOCKER_IMAGE_DIGEST_API" \
          -e DOCKER_IMAGE_DIGEST_RELAYER="$$DOCKER_IMAGE_DIGEST_RELAYER" \
          -e DOCKER_IMAGE_DIGEST_INDEXER="$$DOCKER_IMAGE_DIGEST_INDEXER" \
          -e DOCKER_IMAGE_DIGEST_LAB_RUNNER="$$DOCKER_IMAGE_DIGEST_LAB_RUNNER"
LAB_PY = $(if $(HOST_PY),uv run python,$(LAB_RUN) $(LAB_ENV) ecclab/lab python)

cycle: images-ensure
	@eval "$$(DOCKER='$(DOCKER)' bash scripts/ops/image-digests.sh)"; $(LAB_PY) -m lab.cycle --track $(TRACK)

run-track: images-ensure
	@eval "$$(DOCKER='$(DOCKER)' bash scripts/ops/image-digests.sh)"; $(LAB_PY) -m lab.run_track --track $(TRACK) --profile $(PROFILE)

report: images-ensure
	@test -n "$(RUN_ID)" || { echo "make report needs RUN_ID=<run-id> (lab.cli requires --run-id)" >&2; exit 2; }
	$(LAB_PY) -m lab.cli report --run-id $(RUN_ID)

# Destructive: removes the lab DB volume and chain state. Export evidence first.
reset-demo: compose-env
	@bash scripts/chain/down.sh || true
	$(COMPOSE) down -v || true

# Dashboard read-only + bundle bằng chứng cho tab "Kết quả lab" của DApp (apps/dapp/public/lab/).
# The chart renderer used to write BOTH copies — runtime/dashboard/figures AND the 14 tracked PNGs in
# docs/report/figures — so this target silently rewrote committed binaries and left the tree dirty, and
# guard-mutation / reference-probes then refused to run. `write_dashboard` now passes doc=False, so the
# dashboard copy is the only thing written (on the container path and with HOST_PY=1 alike; the compose
# dashboard service keeps its tmpfs over the same path as a second line of defence).
# Regenerate the committed figures on purpose with `make doc-figures`.
dashboard: images-ensure
	$(LAB_PY) -m lab.reporting.dashboard --bundle apps/dapp/public/lab

# The committed report figures, regenerated on purpose (this is the ONLY target that rewrites docs/report/figures).
doc-figures: images-ensure
	$(LAB_PY) -c 'from lab.reporting.charts import write_charts; print("\n".join(str(p) for p in write_charts()))'

# ---- Hai công cụ tự kiểm không nằm trong CI -------------------------------------
# `testpaths = ["lab/tests"]` không gom hai script thuần này, và hai bước pytest của CI chỉ nhắm
# `lab/tests` (+ `tests/integration`), nên không bước nào chạy chúng. Hai target dưới đây chạy lại đúng
# dạng lệnh mà tệp log kiểm chứng của cây đã ghi ở mục 10 và mục 11: bộ canh thử đột biến áp từng mutation
# một dòng lên guard rồi khôi phục, còn ba probe của bảng tham khảo phá từng claim rồi khôi phục văn xuôi
# từng byte. Cả hai ĐỔI cây làm việc trong khi chạy và tự khôi phục, nên chúng ở đây mà không ở trong CI.
# `--workdir` nằm ngoài repo và đổi được bằng `GUARD_WORKDIR` (mặc định `/tmp/ecclab-guard`), vì máy nào
# cũng có `/tmp` nhưng không máy nào có sẵn `/tmp/opencode` của máy đo.
GUARD_WORKDIR ?= /tmp/ecclab-guard

guard-mutation:
	python3 scripts/tests/guard_mutation_harness.py --workdir $(GUARD_WORKDIR)/mutation

reference-probes:
	python3 scripts/tests/reference_table_probes.py --workdir $(GUARD_WORKDIR)/probes
