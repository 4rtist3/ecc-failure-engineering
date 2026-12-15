# Track F OpenSSL pair (ecclab/openssl): TWO DISTINCT source builds of OpenSSL 3.0.x, side by side.
#   /opt/openssl-vuln    = 3.0.15  (last 3.0 release BEFORE the CVE-2024-13176 fix)
#   /opt/openssl-patched = 3.0.16  (first 3.0 release WITH the fix: timing side-channel in ECDSA signature
#                                   computation, fixed by openssl/openssl commit in the Jan-2025 advisory)
# Both are built from the official tarballs (sha256-pinned), shared libs only, no docs/tests, each with its own rpath.
# Build context: repo root.   docker build -f deploy/docker/openssl.Dockerfile -t ecclab/openssl .
FROM python:3.12-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential perl curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
ARG VULN_VER=3.0.15
ARG VULN_SHA=23c666d0edf20f14249b3d8f0368acaee9ab585b09e1de82107c66e1f3ec9533
ARG PATCHED_VER=3.0.16
ARG PATCHED_SHA=57e03c50feab5d31b152af2b764f10379aecd8ee92f16c985983ce4a99f7ef86
WORKDIR /src
RUN set -eux; \
    for spec in "vuln:${VULN_VER}:${VULN_SHA}" "patched:${PATCHED_VER}:${PATCHED_SHA}"; do \
      name=${spec%%:*}; rest=${spec#*:}; ver=${rest%%:*}; sha=${rest#*:}; \
      curl -fsSL -o o.tgz https://github.com/openssl/openssl/releases/download/openssl-${ver}/openssl-${ver}.tar.gz; \
      echo "${sha}  o.tgz" | sha256sum -c -; \
      mkdir b-$name && tar xzf o.tgz -C b-$name --strip-components=1 && rm o.tgz; \
      cd b-$name; \
      ./Configure --prefix=/opt/openssl-$name --libdir=lib no-tests shared \
          -Wl,-rpath,/opt/openssl-$name/lib; \
      make -j"$(nproc)" build_sw; make install_sw; cd ..; rm -rf b-$name; \
    done; \
    /opt/openssl-vuln/bin/openssl version; /opt/openssl-patched/bin/openssl version

FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*
COPY --from=build /opt/openssl-vuln /opt/openssl-vuln
COPY --from=build /opt/openssl-patched /opt/openssl-patched
ENV ECCLAB_OPENSSL_ROOT=/opt
