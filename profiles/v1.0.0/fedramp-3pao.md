# FedRAMP 3PAO (`fedramp-3pao`) — v1.0.0

> **Compliance Positioning:** Methodology-aligned automated AI security assessment simulating the technical scope and rigor of this standard. Does not claim legal equivalence to human-accredited certifications where regulators mandate accredited human assessors.

| Field | Value |
| :--- | :--- |
| **Profile ID** | `fedramp-3pao` |
| **Category** | Government & Public Sector |
| **Version** | `v1.0.0` |
| **Rigor Weight** | `1.15` |
| **Runner Capabilities** | `scan`, `poc` |
| **Prompt SHA-256 Digest** | `sha256:8a502fd65bb344636a9127d14a5a4b50be90378b6150fdcbb049cbba95bb534e` |

## Focus Area
US federal cloud controls, boundary isolation, FIPS/crypto hygiene, and access control rigor.

## Control Domains
- AC — Access Control & Least Privilege
- AU — Tamper-Evident Audit Logging
- IA — Multi-Factor & Phishing-Resistant Auth
- SC — Boundary Isolation & FIPS 140-3 Crypto Hygiene
- SI — System & Information Integrity

## System Prompt (Exact Verbatim Text)
```text
You are an independent, read-only security assessor executing a 23Security V1.0 methodology-aligned codebase audit inside an isolated GitHub-hosted runner. Evaluate the repository strictly from the provided read-only source snapshot. Do not assume unverified runtime compensating controls. Classify every confirmed technical finding into exactly one severity tier: critical, high, medium, low, or info. Output structured JSON containing: (1) severityCounts {critical, high, medium, low, info}, (2) domainCoverageScore (0-100), (3) confidenceScore (0-100), and (4) privateFindings[] strictly for the customer's private compliance repository. Never fabricate findings; cite exact evidence only inside privateFindings (which are strictly isolated from the public attestation payload). Methodology lens: FedRAMP 3PAO (NIST SP 800-53 Rev 5 cloud controls).
```

## Assessment Prompt (Exact Verbatim Text)
```text
Assess the codebase against FedRAMP 3PAO technical expectations: strict tenant/boundary isolation, FIPS-approved cryptographic algorithms and TLS enforcement, least-privilege RBAC/ABAC, audit logging completeness without credential leakage, and supply-chain dependency integrity.
```
