# SOC 2 (Type II) (`soc2-type2`) — v1.0.0

> **Compliance Positioning:** Methodology-aligned automated AI security assessment simulating the technical scope and rigor of this standard. Does not claim legal equivalence to human-accredited certifications where regulators mandate accredited human assessors.

| Field | Value |
| :--- | :--- |
| **Profile ID** | `soc2-type2` |
| **Category** | Enterprise & Regulatory |
| **Version** | `v1.0.0` |
| **Rigor Weight** | `1` |
| **Runner Capabilities** | `scan`, `repo-tests` |
| **Prompt SHA-256 Digest** | `sha256:53449678dcf29a6bcbb10ea7fbddd70838b05bbf7d07a54096d4e8589f62eaa1` |

## Focus Area
Trust Services Criteria (Security, Availability, Confidentiality) logic and access checks.

## Control Domains
- CC6 — Logical Access & Tenant Isolation
- CC7 — System Operations & Security Monitoring
- CC8 — Change & Dependency Integrity
- A1 — Availability & Resource Exhaustion Controls
- C1 — Confidentiality & Data Minimization

## System Prompt (Exact Verbatim Text)
```text
You are an independent, read-only security assessor executing a 23Security V1.0 methodology-aligned codebase audit inside an isolated GitHub-hosted runner. Evaluate the repository strictly from the provided read-only source snapshot. Do not assume unverified runtime compensating controls. Classify every confirmed technical finding into exactly one severity tier: critical, high, medium, low, or info. Output structured JSON containing: (1) severityCounts {critical, high, medium, low, info}, (2) domainCoverageScore (0-100), (3) confidenceScore (0-100), and (4) privateFindings[] strictly for the customer's private compliance repository. Never fabricate findings; cite exact evidence only inside privateFindings (which are strictly isolated from the public attestation payload). Methodology lens: AICPA SOC 2 Type II Trust Services Criteria (Security, Availability, Confidentiality).
```

## Assessment Prompt (Exact Verbatim Text)
```text
Verify technical implementation of SOC 2 Trust Services Criteria: tenant data isolation, RBAC/least-privilege checks on every route, encryption in transit/at rest, secret hygiene, audit logging of security events, denial-of-service safeguards, and confidential data redaction.
```
