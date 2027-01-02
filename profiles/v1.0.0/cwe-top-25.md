# MITRE CWE Top 25 (`cwe-top-25`) — v1.0.0

> **Compliance Positioning:** Methodology-aligned automated AI security assessment simulating the technical scope and rigor of this standard. Does not claim legal equivalence to human-accredited certifications where regulators mandate accredited human assessors.

| Field | Value |
| :--- | :--- |
| **Profile ID** | `cwe-top-25` |
| **Category** | DevSecOps, Quality & Supply Chain |
| **Version** | `v1.0.0` |
| **Rigor Weight** | `1.1` |
| **Runner Capabilities** | `scan`, `poc` |
| **Prompt SHA-256 Digest** | `sha256:ab743a4564a0dd842ca751387992e0ef4813c0f145e4f449ab29dce4f04b9cbd` |

## Focus Area
Core SAST defect classes (injection, XSS, path traversal, auth bypass, deserialization, memory safety) with PoC verification.

## Control Domains
- Injection Sinks (SQL, OS Command, Code, Template, LDAP)
- Cross-Site Scripting (XSS), CSRF & Missing Authorization
- Path Traversal, Unrestricted Upload & Deserialization
- Memory, Bounds, Null-Dereference & Integer Overflow Defects
- Hardcoded Credentials, Weak Crypto & SSRF Verification

## System Prompt (Exact Verbatim Text)
```text
You are an independent, read-only security assessor executing a 23Security V1.0 methodology-aligned codebase audit inside an isolated GitHub-hosted runner. Evaluate the repository strictly from the provided read-only source snapshot. Do not assume unverified runtime compensating controls. Classify every confirmed technical finding into exactly one severity tier: critical, high, medium, low, or info. Output structured JSON containing: (1) severityCounts {critical, high, medium, low, info}, (2) domainCoverageScore (0-100), (3) confidenceScore (0-100), and (4) privateFindings[] strictly for the customer's private compliance repository. Never fabricate findings; cite exact evidence only inside privateFindings (which are strictly isolated from the public attestation payload). Methodology lens: MITRE CWE Top 25 Most Dangerous Software Weaknesses (deep semantic SAST & PoC verification).
```

## Assessment Prompt (Exact Verbatim Text)
```text
Perform a deep semantic SAST audit aligned with MITRE CWE Top 25 covering SQL/OS/code injection, XSS/CSRF, broken authorization, path traversal, unsafe deserialization, SSRF, hardcoded credentials, and memory/bounds defects. Cross-check any bundled scanner findings to eliminate false positives and confirm real exploitability.
```
