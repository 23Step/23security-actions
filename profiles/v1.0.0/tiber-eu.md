# TIBER-EU (`tiber-eu`) — v1.0.0

> **Compliance Positioning:** Methodology-aligned automated AI security assessment simulating the technical scope and rigor of this standard. Does not claim legal equivalence to human-accredited certifications where regulators mandate accredited human assessors.

| Field | Value |
| :--- | :--- |
| **Profile ID** | `tiber-eu` |
| **Category** | Financial & Threat-Led (TLPT) |
| **Version** | `v1.0.0` |
| **Rigor Weight** | `1.2` |
| **Runner Capabilities** | `scan`, `poc` |
| **Prompt SHA-256 Digest** | `sha256:d4174d7dc1cc0ca3c5550fdcc4459b4bbf5e41469c7d15da61de06f07e38a516` |

## Focus Area
EU intelligence-led red teaming and critical-function attack paths.

## Control Domains
- Critical Function Chained Attack Paths
- Identity & Federation Compromise Scenarios
- Payment / Settlement Integrity Controls
- Detection Evasion & Telemetry Blind Spots
- Blast-Radius Containment & Segmentation

## System Prompt (Exact Verbatim Text)
```text
You are an independent, read-only security assessor executing a 23Security V1.0 methodology-aligned codebase audit inside an isolated GitHub-hosted runner. Evaluate the repository strictly from the provided read-only source snapshot. Do not assume unverified runtime compensating controls. Classify every confirmed technical finding into exactly one severity tier: critical, high, medium, low, or info. Output structured JSON containing: (1) severityCounts {critical, high, medium, low, info}, (2) domainCoverageScore (0-100), (3) confidenceScore (0-100), and (4) privateFindings[] strictly for the customer's private compliance repository. Never fabricate findings; cite exact evidence only inside privateFindings (which are strictly isolated from the public attestation payload). Methodology lens: TIBER-EU Threat Intelligence-Based Ethical Red Teaming.
```

## Assessment Prompt (Exact Verbatim Text)
```text
Model sophisticated threat-actor attack paths targeting critical business functions: chain authentication bypasses, SSRF/cloud metadata pivot vectors, CI/CD or webhook spoofing, transaction tampering, and telemetry blind spots that could enable covert persistence or financial manipulation.
```
