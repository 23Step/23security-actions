# 23security-actions (`23Security.io`)

Open-source, strictly versioned GitHub Actions, methodology-aligned prompt profiles, zero-code-access runner, and offline cryptographic CLI verifier for **[23Security](https://23security.io)**.

## Core Guarantees
1. **Zero Code Access:** Everything executes read-only inside the customer's own official GitHub-hosted runner. 23Security never clones, receives, stores, or inspects customer source code or LLM API keys.
2. **Zero Vulnerability Leakage:** The sanitized attestation payload is schema-locked and leak-scanned to forbid source code, file paths, exploit details, and raw findings.
3. **Independent V1.0 Model Scoring:**
   - `23Sec-V1.0-Gemini` (`gemini-neon xhard`)
   - `23Sec-V1.0-Opus` (`opus 5.6 max`)
   - `23Sec-V1.0-Astra` (`Astra 6.3 max`)
4. **Anti-Tampering:** Rejects self-hosted runners, forked workflows, unapproved models, TLS downgrades, and custom API endpoint/proxy overrides.

## Usage in Your Repository

```yaml
name: 23Security Attestation
on:
  workflow_dispatch:
  # Optional scheduled cadence (UTC, default branch):
  # schedule:
  #   - cron: "17 3 * * *"    # Daily   (03:17 UTC)
  #   - cron: "17 3 * * 1"    # Weekly  (Mondays 03:17 UTC)
  #   - cron: "17 3 1 * *"    # Monthly (1st of month 03:17 UTC)

jobs:
  attest:
    uses: 23Step/23security-actions/.github/workflows/23sec-attest.yml@v1.0.0
    permissions:
      contents: read
      id-token: write
    with:
      company_slug: your-company
      profiles: crest,soc2-type2,owasp-asvs
      models: "gemini-neon xhard,opus 5.6 max,Astra 6.3 max"
      # Optional: exit 0 instead of failing if 0 credits remain (zero LLM tokens are spent either way)
      skip_if_no_credits: false
    secrets:
      GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
      OPUS_API_KEY: ${{ secrets.OPUS_API_KEY }}
      ASTRA_API_KEY: ${{ secrets.ASTRA_API_KEY }}
```

### Pre-Flight Credit & OIDC Check
Before reading the repository or calling any BYOK LLM provider, the runner calls `POST https://api.23security.io/api/v1/attestations/preflight` with a GitHub OIDC token to verify runner/workflow integrity and confirm unused run credits (triggering configured auto-top-up automatically if enabled). If 0 credits remain, the run aborts cleanly with **zero BYOK LLM tokens spent**. Configure scheduled cadences, skip-if-no-commits guards, and recurring subscriptions at **[23security.io/start](https://23security.io/start)**.

## Offline Post-Quantum Cryptographic Verification (`23sec-verify`)

Verifies NIST FIPS 204 `ML-DSA-87` (RFC 9964 `AKP` JWKS) signatures — with legacy Ed25519 verification support (add `--require-pqc` to reject legacy signatures):

```bash
npx 23sec-verify ./attestation.json --jwks https://api.23security.io/.well-known/23sec-jwks.json --require-pqc
```

## Versioned Testing Profiles (`profiles/v1.0.0/`)
All 16 methodology-aligned profiles (CREST, FedRAMP 3PAO, NCSC CHECK, NIST SP 800-115, TIBER-EU, DORA TLPT, CBEST, PCI DSS / QSA, iCAST, STAR-FS, SOC 2 Type II, ISO/IEC 27001, HIPAA, NIS2, OWASP ASVS, OWASP LLM & Agentic) are published with deterministic SHA-256 prompt digests in `profiles/v1.0.0/`.
