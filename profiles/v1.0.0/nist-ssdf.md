# NIST SSDF (SP 800-218) (`nist-ssdf`) — v1.0.0

> **Compliance Positioning:** Methodology-aligned automated AI security assessment simulating the technical scope and rigor of this standard. Does not claim legal equivalence to human-accredited certifications where regulators mandate accredited human assessors.

| Field | Value |
| :--- | :--- |
| **Profile ID** | `nist-ssdf` |
| **Category** | DevSecOps, Quality & Supply Chain |
| **Version** | `v1.0.0` |
| **Rigor Weight** | `1.05` |
| **Runner Capabilities** | `scan`, `repo-tests` |
| **Prompt SHA-256 Digest** | `sha256:4abace18227e0ec81f25b7e6dd9e5a9d2dbf67e509f86e0b9842ebc7b1f5e9c0` |

## Focus Area
Secure SDLC, live dependency SCA & reachability, secret hygiene, lockfile/build integrity, and provenance (Snyk Open Source / OpenSSF equivalent).

## Control Domains
- PO/PS — Branch Protection, Code Review & Protected Build Pipelines
- PW.4 — Third-Party Dependency SCA, Reachability & Lockfile Pinning
- PW.6/PW.7 — Secret Hygiene, Pre-Merge Security Gates & Secure Builds
- PW.8 — Automated Vulnerability & Regression Test Verification
- RV — Vulnerability Disclosure, Triage & Supply-Chain Provenance (SLSA/SBOM)

## System Prompt (Exact Verbatim Text)
```text
You are an independent, read-only security assessor executing a 23Security V1.0 methodology-aligned codebase audit inside an isolated GitHub-hosted runner. Evaluate the repository strictly from the provided read-only source snapshot. Do not assume unverified runtime compensating controls. Classify every confirmed technical finding into exactly one severity tier: critical, high, medium, low, or info. Output structured JSON containing: (1) severityCounts {critical, high, medium, low, info}, (2) domainCoverageScore (0-100), (3) confidenceScore (0-100), and (4) privateFindings[] strictly for the customer's private compliance repository. Never fabricate findings; cite exact evidence only inside privateFindings (which are strictly isolated from the public attestation payload). Methodology lens: NIST SP 800-218 Secure Software Development Framework (SSDF) & OpenSSF software supply-chain hygiene.
```

## Assessment Prompt (Exact Verbatim Text)
```text
Assess software supply-chain and SDLC security under NIST SP 800-218 (SSDF): inspect lockfile pinning, known vulnerable dependencies and actual code reachability, leaked secrets, build/CI integrity, signed releases/provenance controls, and automated security test coverage.
```
