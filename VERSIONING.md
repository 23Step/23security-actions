# 23Security Versioning & Score Stability Policy

23Security treats every `MAJOR` runner release as a **locked Benchmark Edition** so that security scores stay reproducible in CI and comparable across companies on public Trust Pages and the Leaderboard.

---

## Edition Mapping (`Runner Major === Benchmark Edition`)

| Runner Tag | Floating Tag (Recommended) | Benchmark Edition | Profile Pack | Locked Models (1 per brand) |
| :--- | :--- | :--- | :--- | :--- |
| `v1.0.0`, `v1.x.y` | `@v1` / `:v1` | `23Sec-V1.0-*` | `profiles/v1.0.x/` | `gemini-neon-1-xhard` (`23Sec-V1.0-Gemini`), `opus-5.6-max` (`23Sec-V1.0-Opus`), `astra-6.3-max` (`23Sec-V1.0-Astra`) |
| `v2.0.0`, `v2.x.y` *(future)* | `@v2` / `:v2` | `23Sec-V2.0-*` | `profiles/v2.0.x/` | Next locked flagship trio |

> **Core Guarantee:** Moving a floating major tag (`@v1` / `:v1`) **never** swaps existing locked models or tightens scoring rigor. Every `23Sec-V1.0-Opus`, `23Sec-V1.0-Gemini`, and `23Sec-V1.0-Astra` score evaluates your code with the exact same locked model, methodology prompts, and 0–950 scoring curve.

---

## Semantic Versioning Rules (`vMAJOR.MINOR.PATCH`)

### `MAJOR` (`v1.x.x` → `v2.0.0`, new `@v2` / `:v2` tag)
**New benchmark edition or breaking CI/protocol change. Customers must explicitly opt in.**

Any of the following requires a `MAJOR` bump:
- **Model swap for an existing brand:** replacing a locked model (e.g., `opus-5.6-max` → `opus-6.0-max`, `gemini-neon-1-xhard` → `gemini-neon-2-xhard`, `astra-6.3-max` → `astra-7.0-max`) or changing reasoning/effort settings that alter model behavior.
- **Scoring-relevant methodology change:** tightening or expanding profile prompts (`systemPrompt` / `assessmentPrompt`) to catch new vulnerability classes, upgrading underlying standards (e.g., OWASP ASVS v4 → v5, PCI DSS v4.0.1 → v4.1), modifying `PROFILE_RIGOR_WEIGHTS`, or modifying the 0–950 score/grade formula.
- **Benchmark edition bump:** introducing new score identifiers (`23Sec-V1.0-*` → `23Sec-V2.0-*`).
- **Breaking workflow, CLI, or schema changes:** renaming or removing GitHub Action inputs, `SEC23_*` environment variables, CLI flags, artifact paths, profile IDs, or breaking attestation bundle / zkTLS receipt schemas.

**Migration & Sunset Policy:**
- Floating `@v1` / `:v1` **never** crosses a `MAJOR` boundary.
- Scores from `V1.0` and `V2.0` use distinct score identifiers and are never mixed under the same label.
- Every new benchmark edition ships with a **60–90 day overlap window** during which `23security.io` accepts both editions so teams can test the new edition privately, remediate newly flagged findings, and publish on their own schedule.
- After the overlap window, the previous edition sunsets for new public leaderboard rankings (existing signed bundles remain permanently verifiable offline via `23sec-verify` and `/verify`).

### `MINOR` (`v1.0.x` → `v1.1.0`, moves `@v1` / `:v1`)
**Backward-compatible new capabilities with zero score drift on existing runs.**

Includes purely additive changes:
- **New runner & CI capabilities:** new optional workflow inputs (e.g., `dry_run`, `skip_if_no_credits`), new CI/OIDC integrations (e.g., GitLab CI, Bitbucket Pipelines, CircleCI), improved local report/SARIF formatting, and prover performance improvements.
- **New testing profiles:** adding a new methodology profile ID without altering any existing profile's text or SHA-256 `promptDigest`.
- **New independent AI brand:** adding a new provider score lane without modifying existing Gemini, Opus, or Astra bindings.
- **Backward-compatible verifier additions:** optional metadata fields or verification speedups.

Platform support for any new profile, brand, or optional input is always deployed **before** the runner `MINOR` tag is published.

### `PATCH` (`v1.0.0` → `v1.0.1`, moves `@v1` / `:v1`)
**Bugfixes, security patches, and score-neutral mechanical fixes.**

Includes:
- **Runner & prover bugfixes:** Git snapshot edge cases (`safe.directory`, encodings), TLS/WebSocket reconnect handling, HTTP retry/backoff, OIDC parsing fixes, and SARIF escaping fixes.
- **Security & dependency patches:** Node.js / Rust crate CVE patches, base container security updates, and anti-tampering hardening.
  - *Critical soundness exception:* If a patch closes an exploitable zkTLS or tampering flaw, the platform may raise its minimum accepted `actionVersion` at `/preflight` so exact-pinned runners receive a clear upgrade error.
- **Non-hashed metadata & documentation fixes:** typos in `focusArea`, `methodologyDisclaimer`, README, or UI copy (fields excluded from `computePromptDigest`).
- **Rare mechanical prompt bugfix (score-neutral only):** fixing malformed JSON output instructions or upstream API formatting needed to keep the *exact same locked model* working. Because any byte change to `systemPrompt` or `assessmentPrompt` changes `promptDigest`, the internal profile pack increments its patch version (`1.0.0` → `1.0.1`) while the platform keeps both digests allowlisted so exact-pinned `@v1.0.0` runs continue working uninterrupted. `PATCH` is **never** used to tighten audit rigor.

---

## Unexpected LLM Provider Deprecations

If an AI lab unexpectedly retires one of the locked model APIs before the next planned benchmark edition, 23Security pulls forward the next `MAJOR` edition (`@v2` / `23Sec-V2.0`), refreshes the model set and any queued methodology updates together, and notifies `@v1` users ahead of the lab's shutdown date. We never silently substitute a different model inside a `PATCH` release.

---

## Customer CI Pinning Guide

### Recommended Default — Floating Major (`@v1` / `:v1`)
- **GitHub Actions:** `uses: 23Step/23security-actions/.github/workflows/23sec-attest.yml@v1`
- **Container image (GitLab, Bitbucket, Azure DevOps, Jenkins):** `ghcr.io/23step/23sec-runner:v1`
- **What you get:** Automatic bugfixes, security patches, and additive runner features — with **guaranteed zero model or scoring drift** within `23Sec-V1.0`.

### Strict Change-Control — Exact Pin (`@v1.0.0` / `:v1.0.0`)
- **GitHub Actions:** `uses: 23Step/23security-actions/.github/workflows/23sec-attest.yml@v1.0.0` *(or full 40-char commit SHA)*
- **Container image:** `ghcr.io/23step/23sec-runner:v1.0.0` *(or `@sha256:...` digest)*
- **What you get:** 100% immutable runner binary, locked models, and prompts until bumped via an explicit PR.

### Choosing Models Inside `v1`
Because `v1` locks each brand to its exact `23Sec-V1.0` model, CI configs strictly accept **brand selectors** (or `*`) for the providers you have BYOK keys for — never raw model slugs or `-latest` aliases:
- **Default:** `gemini,opus,astra` (resolves to `gemini-neon-1-xhard`, `opus-5.6-max`, `astra-6.3-max`)
- **Single brand or subset:** e.g. `opus` or `gemini,opus`
- **All approved brands:** `*`

Signed attestation bundles, zkTLS receipts, and Trust Pages continue recording the exact canonical `modelId` (`gemini-neon-1-xhard`, `opus-5.6-max`, `astra-6.3-max`) for full cryptographic auditability.

---

## Release Note Header Convention

Every GitHub Release on `23Step/23security-actions` includes a standardized one-line impact header:

```text
Benchmark Edition: 23Sec-V1.0 · Release Type: Runner Patch · Scoring Impact: None
```
