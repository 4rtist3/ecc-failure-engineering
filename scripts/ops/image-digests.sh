#!/usr/bin/env bash
# Prints `export DOCKER_IMAGE_DIGEST_<SERVICE>=sha256:...` for each built lab image, for `eval "$(bash scripts/ops/image-digests.sh)"`.
# The names are what lab/common/manifest.py:image_digests() reads (LAB_RUNNER -> "lab-runner") and what
# deploy/compose/stack.yml forwards to lab-runner. A missing image is skipped (the manifest omits it), never faked.
# A second group, `DOCKER_IMAGE_PIN_<SERVICE>`, pins the four images that do NOT reach the run manifest (edge, chain,
# deployer, dashboard) for `make verify-images` only: a different variable name on purpose, so the manifest keeps
# exactly the four entries it has always had.
set -euo pipefail
DOCKER="${DOCKER:-$(docker info >/dev/null 2>&1 && echo docker || echo sudo docker)}"
for pair in API:ecclab/backend RELAYER:ecclab/backend INDEXER:ecclab/backend LAB_RUNNER:ecclab/lab; do
  svc="${pair%%:*}"; img="${pair#*:}"
  id="$($DOCKER image inspect --format '{{.Id}}' "$img" 2>/dev/null || true)"
  if [ -n "$id" ]; then printf 'export DOCKER_IMAGE_DIGEST_%s=%s\n' "$svc" "$id"; fi
done
for pair in EDGE:ecclab/edge CHAIN:ecclab/foundry DEPLOYER:ecclab/foundry DASHBOARD:ecclab/lab; do
  svc="${pair%%:*}"; img="${pair#*:}"
  id="$($DOCKER image inspect --format '{{.Id}}' "$img" 2>/dev/null || true)"
  if [ -n "$id" ]; then printf 'export DOCKER_IMAGE_PIN_%s=%s\n' "$svc" "$id"; fi
done
exit 0
