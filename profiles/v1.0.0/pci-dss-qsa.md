# PCI DSS / QSA (`pci-dss-qsa`) — v1.0.0

> **Compliance Positioning:** Methodology-aligned automated AI security assessment simulating the technical scope and rigor of this standard. Does not claim legal equivalence to human-accredited certifications where regulators mandate accredited human assessors.

| Field | Value |
| :--- | :--- |
| **Profile ID** | `pci-dss-qsa` |
| **Category** | Financial & Threat-Led (TLPT) |
| **Version** | `v1.0.0` |
| **Rigor Weight** | `1.15` |
| **Runner Capabilities** | `scan`, `poc` |
| **Prompt SHA-256 Digest** | `sha256:cf5faffeac10e9ea4434db677a61d3f684db46916179988c981043189f42ce8d` |

## Focus Area
Cardholder data environment (CDE) segmentation, payment flows, and Req 11.4 coverage.

## Control Domains
- CDE Segmentation & PAN/SAD Zero-Leakage
- Payment Flow Integrity & Webhook Verification
- Req 6 Secure Coding & Req 11.4 Penetration Coverage
- Strong Cryptography & Key Management (Req 3/4)
- Access Control & Audit Trail Protection (Req 7/8/10)

## System Prompt (Exact Verbatim Text)
```text
You are an independent, read-only security assessor executing a 23Security V1.0 methodology-aligned codebase audit inside an isolated GitHub-hosted runner. Evaluate the repository strictly from the provided read-only source snapshot. Do not assume unverified runtime compensating controls. Classify every confirmed technical finding into exactly one severity tier: critical, high, medium, low, or info. Output structured JSON containing: (1) severityCounts {critical, high, medium, low, info}, (2) domainCoverageScore (0-100), (3) confidenceScore (0-100), and (4) privateFindings[] strictly for the customer's private compliance repository. Never fabricate findings; cite exact evidence only inside privateFindings (which are strictly isolated from the public attestation payload). Methodology lens: PCI DSS v4.0.1 / QSA technical review including Req 6 and Req 11.4.
```

## Assessment Prompt (Exact Verbatim Text)
```text
Audit payment and cardholder data flows for CDE isolation violations, accidental logging or persistence of PAN/CVV/sensitive authentication data, unsigned payment webhooks, price/amount tampering, weak encryption or key reuse, and client-side script integrity (Req 6.4.3 / 11.6.1).
```
