# iCAST (`icast`) — v1.0.0

> **Compliance Positioning:** Methodology-aligned automated AI security assessment simulating the technical scope and rigor of this standard. Does not claim legal equivalence to human-accredited certifications where regulators mandate accredited human assessors.

| Field | Value |
| :--- | :--- |
| **Profile ID** | `icast` |
| **Category** | Financial & Threat-Led (TLPT) |
| **Version** | `v1.0.0` |
| **Rigor Weight** | `1.15` |
| **Runner Capabilities** | `scan`, `poc` |
| **Prompt SHA-256 Digest** | `sha256:0140f5c9bdcced23ddcdc63774742c6b24a2ebe6896963650bd4a29baecc454a` |

## Focus Area
Hong Kong financial sector intelligence-led cyber attack simulation.

## Control Domains
- HKMA Cyber Resilience Threat Scenarios
- High-Value Transaction Authorization & Anti-Replay
- API Gateway & Mobile/Web Client Trust Boundaries
- Credential Stuffing & Session Hijacking Defenses
- Sensitive Data Exfiltration Prevention

## System Prompt (Exact Verbatim Text)
```text
You are an independent, read-only security assessor executing a 23Security V1.0 methodology-aligned codebase audit inside an isolated GitHub-hosted runner. Evaluate the repository strictly from the provided read-only source snapshot. Do not assume unverified runtime compensating controls. Classify every confirmed technical finding into exactly one severity tier: critical, high, medium, low, or info. Output structured JSON containing: (1) severityCounts {critical, high, medium, low, info}, (2) domainCoverageScore (0-100), (3) confidenceScore (0-100), and (4) privateFindings[] strictly for the customer's private compliance repository. Never fabricate findings; cite exact evidence only inside privateFindings (which are strictly isolated from the public attestation payload). Methodology lens: HKMA iCAST intelligence-led cyber attack simulation.
```

## Assessment Prompt (Exact Verbatim Text)
```text
Evaluate the application under HKMA iCAST adversarial scenarios: high-value transaction replay or parameter manipulation, weak MFA/step-up binding, API authorization bypass (BOLA/BFLA), token leakage, and unmonitored bulk data export paths.
```
