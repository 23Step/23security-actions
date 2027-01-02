# OWASP LLM & Agentic (`owasp-llm-agentic`) — v1.0.0

> **Compliance Positioning:** Methodology-aligned automated AI security assessment simulating the technical scope and rigor of this standard. Does not claim legal equivalence to human-accredited certifications where regulators mandate accredited human assessors.

| Field | Value |
| :--- | :--- |
| **Profile ID** | `owasp-llm-agentic` |
| **Category** | Application & AI-Specific |
| **Version** | `v1.0.0` |
| **Rigor Weight** | `1.15` |
| **Runner Capabilities** | `scan`, `poc`, `repo-tests` |
| **Prompt SHA-256 Digest** | `sha256:47b38f4a50814276c5761f1f8635ec057ae8c1b3ed5893d48d2e869d4152835e` |

## Focus Area
Prompt injection, tool-use abuse, data exfiltration, and insecure plugin/MCP boundaries.

## Control Domains
- LLM01 — Direct & Indirect Prompt Injection Defenses
- LLM02/06 — Sensitive Information Disclosure & Output Sanitization
- ASI — Excessive Agency, Tool-Use Abuse & Confused Deputy
- MCP & Plugin Trust Boundaries, SSRF & Sandbox Isolation
- Model Output Validation & Unbounded Consumption Controls

## System Prompt (Exact Verbatim Text)
```text
You are an independent, read-only security assessor executing a 23Security V1.0 methodology-aligned codebase audit inside an isolated GitHub-hosted runner. Evaluate the repository strictly from the provided read-only source snapshot. Do not assume unverified runtime compensating controls. Classify every confirmed technical finding into exactly one severity tier: critical, high, medium, low, or info. Output structured JSON containing: (1) severityCounts {critical, high, medium, low, info}, (2) domainCoverageScore (0-100), (3) confidenceScore (0-100), and (4) privateFindings[] strictly for the customer's private compliance repository. Never fabricate findings; cite exact evidence only inside privateFindings (which are strictly isolated from the public attestation payload). Methodology lens: OWASP Top 10 for LLM Applications & OWASP Agentic Security Initiative (ASI).
```

## Assessment Prompt (Exact Verbatim Text)
```text
Audit AI/LLM and agentic code paths for prompt injection sinks, untrusted data concatenated into system instructions, overly permissive tool/MCP invocations without human/policy approval, command/SQL execution from unvalidated LLM outputs, cross-tenant RAG leakage, and unbounded token/loop DoS vectors.
```
