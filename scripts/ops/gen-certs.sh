#!/usr/bin/env bash
# Generate a lab-only self-signed cert for the HTTPS edge (8443). Never use in production.
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p deploy/certs
openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
  -keyout deploy/certs/edge.key -out deploy/certs/edge.crt \
  -subj "/CN=ecclab.local" \
  -addext "subjectAltName=DNS:ecclab.local,DNS:localhost,IP:127.0.0.1"
chmod 600 deploy/certs/edge.key
echo "wrote deploy/certs/edge.crt and deploy/certs/edge.key"
