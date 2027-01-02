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
4. **Independent V1.0 Model Scoring:**
   - `23Sec-V1.0-Gemini` (`gemini-neon-1-xhard`, alias `gemini-neon-latest`)
   - `23Sec-V1.0-Opus` (`opus-5.6-max`, alias `opus-latest`)
   - `23Sec-V1.0-Astra` (`astra-6.3-max`, alias `astra-latest`)
   - Also accepts wildcard `"*"` to run all approved models.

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
    SEC23_MODELS: "gemini-neon-latest,opus-latest,astra-latest"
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
      models: "gemini-neon-latest,opus-latest,astra-latest"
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
All 16 methodology-aligned profiles (CREST, FedRAMP 3PAO, NCSC CHECK, NIST SP 800-115, TIBER-EU, DORA TLPT, CBEST, PCI DSS / QSA, iCAST, STAR-FS, SOC 2 Type II, ISO/IEC 27001, HIPAA, NIS2, OWASP ASVS, OWASP LLM & Agentic) are published with deterministic SHA-256 prompt digests in `profiles/v1.0.0/`.
