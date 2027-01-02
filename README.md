# 23security-actions (`23Security.io`)

Universal open-source **Proxy-Mode TLS 1.3 zkTLS + Git-Lock** attestation runner, methodology-aligned security prompt profiles, and offline post-quantum CLI verifier for **[23Security](https://23security.io)**.

Runs identically across **GitHub Actions** (hosted or self-hosted), **GitLab CI** (GitLab.com & Self-Managed), **Bitbucket Pipelines**, **Azure DevOps**, **Jenkins**, and **self-hosted Git**.

## Core Cryptographic Guarantees
1. **Zero Code Access (Blind Proxy-Mode TLS 1.3 zkTLS):** Source code and BYOK LLM API keys remain end-to-end encrypted to the official LLM provider (`api.anthropic.com`, `generativelanguage.googleapis.com`, `api.astra.ai`). 23Security's TLSNotary verifier sees only TLS 1.3 ciphertext for code and API keys, while cryptographically verifying the provider X.509 certificate, model, exact verbatim system prompt, scores, and authentic `input_tokens`.
2. **Zero Vulnerability Leakage:** `privateFindings` are cryptographically redacted from the zkTLS transcript and saved strictly locally to `.23security-artifacts/compliance-report.md` and `23sec-findings.sarif`.
3. **Deterministic Git-Tree Hash Lock (Phase 1 + Phase 2):**
   - Reads directly from committed Git object storage (`commitSha` + `treeSha`) — never dirty/untracked working-tree files.
   - Commits the exact redacted source-code bytes to a TLSNotary `PlaintextHash` (`SHA256(snapshotBytes || blinder)`) bound into the post-quantum `ML-DSA-87` attestation bundle.
   - Any auditor or enterprise buyer under NDA can verify in **<1 second** with zero LLM cost that the exact committed production branch was audited (`23sec-verify --verify-git`).
4. **Independent V1.0 Model Scoring (Locked by Runner `@v1`):**
   - `gemini` → `gemini-neon-1-xhard` (`23Sec-V1.0-Gemini`)
   - `opus` → `opus-5.6-max` (`23Sec-V1.0-Opus`)
   - `astra` → `astra-6.3-max` (`23Sec-V1.0-Astra`)
   - Runner config accepts brand selectors (`gemini`, `opus`, `astra`) or wildcard `"*"` to run all approved models.

## Universal Usage Across Repo Providers

> **Versioning & Score Stability:** Floating `@v1` / `:v1` tracks non-breaking `v1.x.y` bugfixes and features while keeping `23Sec-V1.0` models and methodology prompts frozen (zero score drift). Use `@v1.0.0` / `:v1.0.0` (or commit/digest pins) for strict change control. See [`VERSIONING.md`](VERSIONING.md) for the full `MAJOR / MINOR / PATCH` contract.

### GitLab CI ([`ci/gitlab/23sec-attest.yml`](ci/gitlab/23sec-attest.yml))
Zero-secret OIDC on GitLab.com via `id_tokens:` (or set `SEC23_RUN_TOKEN` on GitLab Self-Managed):
```yaml
23security_attest:
  image: ghcr.io/23step/23sec-runner:v1
  variables:
    SEC23_COMPANY_SLUG: your-company
    SEC23_PROFILES: "crest,soc2-type2,owasp-asvs"
    SEC23_MODELS: "gemini,opus,astra"
  id_tokens:
    SEC23_OIDC_TOKEN:
      aud: https://api.23security.io
  script:
    - 23sec-runner attest
  artifacts:
    when: always
    access: developer
    paths: [.23security-artifacts/]
```

### GitHub Actions ([`.github/workflows/23sec-attest.yml`](.github/workflows/23sec-attest.yml))
Uses the exact same unified runner (works on both GitHub-hosted and self-hosted runners):
```yaml
jobs:
  attest:
    uses: 23Step/23security-actions/.github/workflows/23sec-attest.yml@v1
    permissions:
      contents: read
      id-token: write
    with:
      company_slug: your-company
      profiles: crest,soc2-type2,owasp-asvs
      models: "gemini,opus,astra"
    secrets:
      GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
      OPUS_API_KEY: ${{ secrets.OPUS_API_KEY }}
      ASTRA_API_KEY: ${{ secrets.ASTRA_API_KEY }}
```

### Bitbucket Pipelines & Azure DevOps
See ready-to-use templates in [`ci/bitbucket/bitbucket-pipelines.yml`](ci/bitbucket/bitbucket-pipelines.yml) and [`ci/azure-devops/23sec-attest.yml`](ci/azure-devops/23sec-attest.yml).

### Dry-Run Mode (Zero AI Cost, Zero Credits)
Pass `dry_run: true` in GitHub Actions (or `SEC23_DRY_RUN=true` / `23sec-runner attest --dry-run` on any CI provider) to verify OIDC / run-token auth, repository binding, read-only Git snapshotting, local artifact generation, and Portal Runs list delivery with **zero BYOK API keys, zero LLM/zkTLS calls, and zero credits consumed**. Dry-run runs appear in your Portal Runs list tagged `Dry Run` and can never be published to your public Trust Page or Leaderboard.

## Offline Post-Quantum + Git Auditor Verification (`23sec-verify`)

Verify NIST FIPS 204 `ML-DSA-87` signatures + zkTLS provenance:
```bash
npx 23sec-verify ./attestation.json --jwks https://api.23security.io/.well-known/23sec-jwks.json --require-pqc
```

Verify deterministically against a Git checkout (`git merge-base --is-ancestor`, `treeSha`, and `SHA256(snapshot || blinder)`):
```bash
npx 23sec-verify ./attestation.json \
  --jwks https://api.23security.io/.well-known/23sec-jwks.json \
  --require-pqc \
  --verify-git ./path/to/repo \
  --branch main \
  --opening ./.23security-artifacts/snapshot-opening-23Sec-V1.0-Opus.json
```

## Versioned Testing Profiles (`profiles/v1.0.0/`)
All 20 methodology-aligned profiles (CREST, FedRAMP 3PAO, NCSC CHECK, NIST SP 800-115, TIBER-EU, DORA TLPT, CBEST, PCI DSS / QSA, iCAST, STAR-FS, SOC 2 Type II, ISO/IEC 27001, HIPAA, NIS2, OWASP ASVS, OWASP LLM & Agentic, MITRE CWE Top 25, ISO/IEC 25010 Quality, CIS Benchmarks IaC, and NIST SSDF SP 800-218) are published with deterministic SHA-256 prompt digests and runner capability tiers (`scan`, `poc`, `repo-tests`) in `profiles/v1.0.0/`.

## Offline Runner Sandbox, Early Fail-Out & Crypto-Sealed Auditor Evidence
- **Profile-Scoped Offline Sandbox (`--sandbox` / `SEC23_SANDBOX=true`):** Executes bundled offline scanners (`scan`), targeted PoC checks (`poc`), and optional repo tests (`repo-tests`) against an immutable `treeSha` archive inside a secretless environment. The canonical execution transcript is committed via `toolTranscriptCommitment` and redacted inside the zkTLS snapshot block.
- **Early Fail-Out + Automatic Credit Return:** Every model evaluation is checked immediately for score/findings parity, minimum coverage floor, and cross-model consistency before spending subsequent tokens or submitting. Any early abort automatically calls `/api/v1/attestations/preflight/release` to return reserved company credits.
- **Crypto-Sealed Evidence Vaults (`.23sec-vault.enc`) — Full Docs: [23security.io/docs/evidence-vault](https://23security.io/docs/evidence-vault):**
  - **Two independent toggles:**
    - `capture_evidence: true` (`--evidence` / `SEC23_CAPTURE_EVIDENCE=true`): Captures SDLC (branch protection, PR approvals, commit provenance) and Access & Identity controls (GitHub/GitLab/Bitbucket/Azure DevOps + optional Okta, Entra ID, Cloudflare) and renders auditor-ready SVG screenshots + HTML packet locally.
    - `seal_audit_artifacts: true` (`--seal-audit-artifacts` / `SEC23_SEAL_AUDIT_ARTIFACTS=true`): Seals private `compliance-report.md`, `23sec-findings.sarif`, `snapshot-opening-*.json` zkTLS blinders, and `attestation.json` into the same encrypted vault so sensitive audit files survive past CI's 30–90 day artifact retention limit.
  - **Post-Quantum Hybrid Encryption:** Encrypts locally inside your CI runner with **NIST FIPS 203 `ML-KEM-768` + `AES-256-GCM`** using only your public key (`SEC23_EVIDENCE_PUBLIC_KEY`). Your private `.jwk` decryption key never enters CI or 23Security, and `evidenceBundleSha256` is sealed into the `ML-DSA-87` signed attestation.
  - **Configurable Multi-Sink Delivery (`evidence_sinks: "artifact,git,gcs"`):**
    - **`artifact`** (default): Private CI workflow artifact (30-day default / 90-day GitHub limit).
    - **`git`**: Pure Git orphan branch (`23sec-evidence`, zero touch to `main`, zero-plaintext enforcement). On GitHub Actions, keep the `attest` LLM job strictly `contents: read` and pair it with an isolated downstream `push_evidence_branch` job using the ephemeral `GITHUB_TOKEN` (zero PAT needed, works even when `main` is branch-protected). For a separate dedicated compliance repo or on **GitLab CI**, **Bitbucket Pipelines**, **Azure DevOps**, and **Jenkins / self-hosted Git**, supply a branch-scoped `SEC23_EVIDENCE_GIT_TOKEN` (Project Access Token, Repository Access Token, PAT, or SSH deploy key).
    - **`s3` / `r2` / `gcs`**: Multi-year cloud object storage buckets — **AWS S3** (`s3://`, with optional S3 Object Lock WORM), **Cloudflare R2** (`r2://`), and **Google Cloud Storage** (`gs://`, OAuth2 Bearer via `SEC23_EVIDENCE_GCS_TOKEN` or bucket-scoped GCS HMAC keys via `SEC23_EVIDENCE_ACCESS_KEY_ID` + `SEC23_EVIDENCE_SECRET_ACCESS_KEY`).
- **One-Time Keypair Setup & Offline Auditor Unlock (Docker or CLI):**
  ```bash
  # Generate keypair locally (store ONLY publicKeyB64url in CI secret SEC23_EVIDENCE_PUBLIC_KEY)
  docker run --rm --entrypoint 23sec-verify ghcr.io/23step/23sec-runner:v1 keygen-evidence > 23sec-evidence-key.jwk
  chmod 600 23sec-evidence-key.jwk

  # Unlock & cryptographically tamper-verify any .23sec-vault.enc offline against attestation.json
  docker run --rm -v "$PWD:/work" -w /work --entrypoint 23sec-verify ghcr.io/23step/23sec-runner:v1 \
    ./attestation.json \
    --open-evidence ./evidence-vault.23sec-vault.enc \
    --evidence-key ./23sec-evidence-key.jwk \
    --out-dir ./auditor-packet
  ```
