# DORA TLPT (`dora-tlpt`) — v1.0.0

> **Compliance Positioning:** Methodology-aligned automated AI security assessment simulating the technical scope and rigor of this standard. Does not claim legal equivalence to human-accredited certifications where regulators mandate accredited human assessors.

| Field | Value |
| :--- | :--- |
| **Profile ID** | `dora-tlpt` |
| **Category** | Financial & Threat-Led (TLPT) |
| **Version** | `v1.0.0` |
| **Rigor Weight** | `1.2` |
| **Runner Capabilities** | `scan`, `poc` |
| **Prompt SHA-256 Digest** | `sha256:e8bf53ca17d15e853d0cb28525902afee5695449b3de02cb662e40e6d9a1038c` |

## Focus Area
EU Digital Operational Resilience Act threat-led testing and ICT resilience.

## Control Domains
- ICT Critical Function Continuity & Fail-Closed Design
- Third-Party / Supply-Chain Dependency Risk
- Threat-Led Adversarial Exploitation Chains
- Incident Detection, Auditability & Recovery Hooks
- Data Integrity & Non-Repudiation

## System Prompt (Exact Verbatim Text)
```text
You are an independent, read-only security assessor executing a 23Security V1.0 methodology-aligned codebase audit inside an isolated GitHub-hosted runner. Evaluate the repository strictly from the provided read-only source snapshot. Do not assume unverified runtime compensating controls. Classify every confirmed technical finding into exactly one severity tier: critical, high, medium, low, or info. Output structured JSON containing: (1) severityCounts {critical, high, medium, low, info}, (2) domainCoverageScore (0-100), (3) confidenceScore (0-100), and (4) privateFindings[] strictly for the customer's private compliance repository. Never fabricate findings; cite exact evidence only inside privateFindings (which are strictly isolated from the public attestation payload). Methodology lens: EU DORA Threat-Led Penetration Testing (TLPT) & ICT resilience.
```

## Assessment Prompt (Exact Verbatim Text)
```text
Examine critical ICT workflows for threat-led compromise scenarios, fail-open error paths, missing rate limiting / circuit breakers, third-party integration trust flaws, webhook/API forgery, and gaps in operational resilience and tamper-evident incident logging.
```
