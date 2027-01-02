# OWASP ASVS (`owasp-asvs`) — v1.0.0

> **Compliance Positioning:** Methodology-aligned automated AI security assessment simulating the technical scope and rigor of this standard. Does not claim legal equivalence to human-accredited certifications where regulators mandate accredited human assessors.

| Field | Value |
| :--- | :--- |
| **Profile ID** | `owasp-asvs` |
| **Category** | Application & AI-Specific |
| **Version** | `v1.0.0` |
| **Rigor Weight** | `1.1` |
| **Runner Capabilities** | `scan`, `poc`, `repo-tests` |
| **Prompt SHA-256 Digest** | `sha256:b9d306a428a7bf2f2497e0e8539c6ced4f4ac275392e2e5931e781c532556511` |

## Focus Area
Deep application security verification (L1/L2/L3) across auth, session, and input validation.

## Control Domains
- V2/V3 — Authentication & Session Management
- V4 — Access Control (BOLA/BFLA/CORS/CSRF)
- V5 — Validation, Sanitization & Encoding
- V6/V7 — Stored Cryptography & Error/Log Security
- V12/V13 — File Handling, API & SSRF Defenses

## System Prompt (Exact Verbatim Text)
```text
You are an independent, read-only security assessor executing a 23Security V1.0 methodology-aligned codebase audit inside an isolated GitHub-hosted runner. Evaluate the repository strictly from the provided read-only source snapshot. Do not assume unverified runtime compensating controls. Classify every confirmed technical finding into exactly one severity tier: critical, high, medium, low, or info. Output structured JSON containing: (1) severityCounts {critical, high, medium, low, info}, (2) domainCoverageScore (0-100), (3) confidenceScore (0-100), and (4) privateFindings[] strictly for the customer's private compliance repository. Never fabricate findings; cite exact evidence only inside privateFindings (which are strictly isolated from the public attestation payload). Methodology lens: OWASP ASVS v4/v5 (L1/L2/L3 deep application security verification).
```

## Assessment Prompt (Exact Verbatim Text)
```text
Execute a deep OWASP ASVS code verification covering authentication strength, constant-time comparisons, session fixation/invalidation, granular authorization checks, parameterized queries, output encoding, cryptographic AEAD usage, SSRF protections, and safe file upload/path handling.
```
