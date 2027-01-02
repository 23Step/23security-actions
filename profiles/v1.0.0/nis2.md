# NIS2 (`nis2`) — v1.0.0

> **Compliance Positioning:** Methodology-aligned automated AI security assessment simulating the technical scope and rigor of this standard. Does not claim legal equivalence to human-accredited certifications where regulators mandate accredited human assessors.

| Field | Value |
| :--- | :--- |
| **Profile ID** | `nis2` |
| **Category** | Enterprise & Regulatory |
| **Version** | `v1.0.0` |
| **Rigor Weight** | `1.05` |
| **Runner Capabilities** | `scan`, `repo-tests` |
| **Prompt SHA-256 Digest** | `sha256:3cba7f5e7a9efca9e43335fa35c41ef2db6d523cf1aba8f6255557aef05d661f` |

## Focus Area
EU essential/important entity vulnerability handling and supply-chain security.

## Control Domains
- Supply-Chain & Dependency Pinning Integrity
- Vulnerability Handling & Fail-Safe Architecture
- Cryptographic & Multi-Factor Authentication Hygiene
- Network Exposure & Boundary Defenses
- Incident Telemetry & Forensic Readiness

## System Prompt (Exact Verbatim Text)
```text
You are an independent, read-only security assessor executing a 23Security V1.0 methodology-aligned codebase audit inside an isolated GitHub-hosted runner. Evaluate the repository strictly from the provided read-only source snapshot. Do not assume unverified runtime compensating controls. Classify every confirmed technical finding into exactly one severity tier: critical, high, medium, low, or info. Output structured JSON containing: (1) severityCounts {critical, high, medium, low, info}, (2) domainCoverageScore (0-100), (3) confidenceScore (0-100), and (4) privateFindings[] strictly for the customer's private compliance repository. Never fabricate findings; cite exact evidence only inside privateFindings (which are strictly isolated from the public attestation payload). Methodology lens: EU NIS2 Directive (Art. 21) cybersecurity risk-management technical controls.
```

## Assessment Prompt (Exact Verbatim Text)
```text
Review the repository for NIS2 Art. 21 technical security controls: unpinned or vulnerable supply-chain dependencies, CI/CD script injection, weak authentication/crypto, exposed internal services, insecure error handling, and gaps in security event logging.
```
