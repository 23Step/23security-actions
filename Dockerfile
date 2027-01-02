# Multi-stage build for the universal 23Security OSS Runner image (`ghcr.io/23step/23sec-runner`)
# Runs identically on GitHub Actions, GitLab CI, Bitbucket Pipelines, Azure DevOps, Jenkins, and local Docker.

FROM rust:1.99-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS rust-builder
WORKDIR /build/zktls
COPY zktls/Cargo.toml zktls/Cargo.lock ./
COPY zktls/src ./src
RUN cargo build --release --locked --bin 23sec-zktls-prover

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS scanner-builder
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates tar && rm -rf /var/lib/apt/lists/*
WORKDIR /tmp/scanners
RUN curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" -o gitleaks.tar.gz && \
    echo "${GITLEAKS_SHA256}  gitleaks.tar.gz" | sha256sum -c - && \
    tar -xzf gitleaks.tar.gz -C /usr/local/bin gitleaks && \
    chmod +x /usr/local/bin/gitleaks
RUN curl -sSfL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" -o trivy.tar.gz && \
    echo "${TRIVY_SHA256}  trivy.tar.gz" | sha256sum -c - && \
    tar -xzf trivy.tar.gz -C /usr/local/bin trivy && \
    chmod +x /usr/local/bin/trivy
RUN mkdir -p /opt/23sec-vuln-db && \
    (trivy image --download-db-only --cache-dir /opt/23sec-vuln-db \
      --db-repository public.ecr.aws/aquasecurity/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2 || true)

FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS node-builder
WORKDIR /build
COPY package.json package-lock.json tsconfig.json ./
COPY src ./src
COPY profiles ./profiles
RUN npm ci --ignore-scripts && npm run build

FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates ripgrep tar && rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 1001 sec23runner && \
    useradd --uid 1001 --gid 1001 --create-home --shell /bin/bash sec23runner
WORKDIR /opt/23sec-runner
COPY --from=rust-builder /build/zktls/target/release/23sec-zktls-prover /usr/local/bin/23sec-zktls-prover
COPY --from=scanner-builder /usr/local/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=scanner-builder /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=scanner-builder --chown=sec23runner:sec23runner /opt/23sec-vuln-db /opt/23sec-vuln-db
COPY --from=node-builder /build/package.json ./package.json
COPY --from=node-builder /build/node_modules ./node_modules
COPY --from=node-builder /build/dist ./dist
COPY --from=node-builder /build/profiles ./profiles
RUN ln -sf /opt/23sec-runner/dist/runner/cli.js /usr/local/bin/23sec-runner && \
    ln -sf /opt/23sec-runner/dist/cli/verify.js /usr/local/bin/23sec-verify && \
    chmod 0755 /usr/local/bin/23sec-runner /usr/local/bin/23sec-verify /usr/local/bin/23sec-zktls-prover \
      /usr/local/bin/gitleaks /usr/local/bin/trivy && \
    chmod -R u+rwX,g+rX,o+rX /opt/23sec-vuln-db
ENV SEC23_ZKTLS_PROVER_BIN=/usr/local/bin/23sec-zktls-prover
ENV SEC23_VULN_DB_DIR=/opt/23sec-vuln-db
ENV HOME=/home/sec23runner
USER sec23runner
HEALTHCHECK --interval=60s --timeout=5s --retries=1 CMD ["node", "-e", "process.exit(0)"]
ENTRYPOINT ["23sec-runner"]
