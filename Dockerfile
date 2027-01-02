# Multi-stage build for the universal 23Security OSS Runner image (`ghcr.io/23step/23sec-runner`)
# Runs identically on GitHub Actions, GitLab CI, Bitbucket Pipelines, Azure DevOps, Jenkins, and local Docker.

FROM rust:latest AS rust-builder
WORKDIR /build/zktls
COPY zktls/Cargo.toml zktls/Cargo.lock ./
COPY zktls/src ./src
RUN cargo build --release --locked --bin 23sec-zktls-prover

FROM node:22-bookworm-slim AS node-builder
WORKDIR /build
COPY package.json package-lock.json tsconfig.json ./
COPY src ./src
COPY profiles ./profiles
RUN npm ci --ignore-scripts && npm run build

FROM node:22-bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates ripgrep tar && rm -rf /var/lib/apt/lists/* && \
    git config --system --add safe.directory '*'
WORKDIR /opt/23sec-runner
COPY --from=rust-builder /build/zktls/target/release/23sec-zktls-prover /usr/local/bin/23sec-zktls-prover
COPY --from=node-builder /build/package.json ./package.json
COPY --from=node-builder /build/node_modules ./node_modules
COPY --from=node-builder /build/dist ./dist
COPY --from=node-builder /build/profiles ./profiles
RUN ln -sf /opt/23sec-runner/dist/runner/cli.js /usr/local/bin/23sec-runner && \
    ln -sf /opt/23sec-runner/dist/cli/verify.js /usr/local/bin/23sec-verify && \
    chmod +x /usr/local/bin/23sec-runner /usr/local/bin/23sec-verify /usr/local/bin/23sec-zktls-prover
ENV SEC23_ZKTLS_PROVER_BIN=/usr/local/bin/23sec-zktls-prover
ENTRYPOINT ["23sec-runner"]
