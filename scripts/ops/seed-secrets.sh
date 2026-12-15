#!/usr/bin/env bash
# Create runtime/secrets/<profile>/{receiver/,jwt/,relayer.key} for the compose stack (Proposal 7.6: secret per
# service, never in Git/image). api mounts receiver/ + jwt/; relayer mounts ONLY relayer.key (read-only). LAB ONLY: the default is anvil account #2's PUBLIC dev key,
# which only exists on the throw-away lab chain. An existing key file is never overwritten.
# Usage: scripts/ops/seed-secrets.sh standard|fixed|D_missing_validation|E_nonce_bias|F_vulnerable_build|G_weak_policy
set -euo pipefail
cd "$(dirname "$0")/../.."
PROFILE="${1:?profile: standard|fixed|D_missing_validation|E_nonce_bias|F_vulnerable_build|G_weak_policy}"
case "$PROFILE" in standard|fixed|D_missing_validation|E_nonce_bias|F_vulnerable_build|G_weak_policy) ;; *) echo "unknown profile: $PROFILE" >&2; exit 2 ;; esac
# Public anvil dev key #2 — same account scripts/backend/smoke.sh and the e2e script use.
DEFAULT_KEY=0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a
DIR="runtime/secrets/$PROFILE"
# Per-service subdirs. receiver/ and jwt/ are written by the api container (uid 1000 = node): make them
# writable by it; relayer.key stays 600. (The 0777 dirs sit under a 700 parent, so only the host user can reach them.)
mkdir -p "$DIR/receiver" "$DIR/jwt"; chmod 700 "$DIR"; chmod 777 "$DIR/receiver" "$DIR/jwt"
if [ -s "$DIR/relayer.key" ]; then
  echo "relayer.key already present for '$PROFILE' (not overwritten)"
else
  ( umask 077; printf '%s\n' "${RELAYER_KEY:-$DEFAULT_KEY}" > "$DIR/relayer.key" )
  chmod 600 "$DIR/relayer.key"
  echo "wrote $DIR/relayer.key"
fi
[ "$(stat -c '%a' "$DIR/relayer.key")" = "600" ] || { echo "$DIR/relayer.key must be mode 600" >&2; exit 1; }
if [ -z "${RELAYER_KEY:-}" ]; then
  echo "WARNING: lab default (anvil #2 public dev key). Never use this file outside the lab chain." >&2
fi
