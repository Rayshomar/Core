# Foundry with the solc that foundry.toml pins built in, for CI runners that cannot reach
# binaries.soliditylang.org (CONTRIBUTING.md, CI variable FOUNDRY_IMAGE). forge keeps solc in
# ~/.svm, so a job finds this copy and downloads nothing. The base is FOUNDRY_IMAGE's default in
# .gitlab-ci.yml; rebuild when it or solc_version changes, then point FOUNDRY_IMAGE at the new tag:
#   docker build -t <registry>/foundry-rs/foundry:v1.8.5-solc-0.8.37 - < contracts/ci.Dockerfile
FROM ghcr.io/foundry-rs/foundry:v1.8.5@sha256:32c8ea9ef052a440cb1620175987a3f49eff8b068a0c6a3d09ebf7f5f9a0e043

ARG SOLC_VERSION=0.8.37

# forge installs a pinned solc on its first build: build an empty contract once.
RUN mkdir -p /tmp/solc/src \
 && printf '[profile.default]\nsolc_version = "%s"\n' "$SOLC_VERSION" > /tmp/solc/foundry.toml \
 && printf '// SPDX-License-Identifier: MIT\npragma solidity %s;\ncontract A {}\n' "$SOLC_VERSION" > /tmp/solc/src/A.sol \
 && cd /tmp/solc && forge build \
 && rm -rf /tmp/solc \
 && "$HOME/.svm/$SOLC_VERSION/solc-$SOLC_VERSION" --version
