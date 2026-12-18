# Solidity toolchain image (ecclab/foundry): forge/anvil/cast + a pre-fetched solc 0.8.28.
# contracts/ is bind-mounted at run time; only the compiler is baked so tests need no network.
# Build context: repo root.   docker build -f deploy/docker/foundry.Dockerfile -t ecclab/foundry .
FROM ghcr.io/foundry-rs/foundry:stable

USER root
ENV HOME=/home/forge
# Warm the svm cache with the exact solc the project pins (contracts/foundry.toml: solc = "0.8.28").
RUN mkdir -p /tmp/warm/src && cd /tmp/warm \
 && printf '[profile.default]\nsolc = "0.8.28"\n' > foundry.toml \
 && printf '// SPDX-License-Identifier: MIT\npragma solidity 0.8.28;\ncontract W {}\n' > src/W.sol \
 && forge build >/dev/null \
 && rm -rf /tmp/warm \
 && mkdir -p /w/deployments /w/contracts \
 && chown -R 1000:1000 /w \
 && chmod -R a+rwX /w \
 && chmod -R a+rwX /home/forge
WORKDIR /w/contracts
# The base image sets ENTRYPOINT ["/bin/sh","-c"]; clear it so `docker run ecclab/foundry forge test` works.
ENTRYPOINT []
CMD ["forge", "test", "-q"]
