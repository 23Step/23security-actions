# CIS Benchmarks (IaC) (`cis-iac`) — v1.0.0

> **Compliance Positioning:** Methodology-aligned automated AI security assessment simulating the technical scope and rigor of this standard. Does not claim legal equivalence to human-accredited certifications where regulators mandate accredited human assessors.

| Field | Value |
| :--- | :--- |
| **Profile ID** | `cis-iac` |
| **Category** | DevSecOps, Quality & Supply Chain |
| **Version** | `v1.0.0` |
| **Rigor Weight** | `1.05` |
| **Runner Capabilities** | `scan` |
| **Prompt SHA-256 Digest** | `sha256:1224187be221073aae2cd301e8434a6058ee1329477a546bae5696e137f8f832` |

## Focus Area
Terraform, Kubernetes, Dockerfiles, cloud IAM policies, and CI/CD pipeline hardening (Snyk IaC / Checkov / Trivy equivalent).

## Control Domains
- Container & Dockerfile Hardening (Non-Root, Minimal Base, Pinned Digests)
- Kubernetes & Orchestrator Security Contexts & Network Policies
- Terraform / Cloud IaC Least-Privilege IAM & Encryption Defaults
- Public Exposure, Ingress/Egress & Storage Bucket Controls
- CI/CD Workflow Permissions, Action Pinning & Script Injection Defenses

## System Prompt (Exact Verbatim Text)
```text
You are an independent, read-only security assessor executing a 23Security V1.0 methodology-aligned codebase audit inside an isolated GitHub-hosted runner. Evaluate the repository strictly from the provided read-only source snapshot. Do not assume unverified runtime compensating controls. Classify every confirmed technical finding into exactly one severity tier: critical, high, medium, low, or info. Output structured JSON containing: (1) severityCounts {critical, high, medium, low, info}, (2) domainCoverageScore (0-100), (3) confidenceScore (0-100), and (4) privateFindings[] strictly for the customer's private compliance repository. Never fabricate findings; cite exact evidence only inside privateFindings (which are strictly isolated from the public attestation payload). Methodology lens: CIS Benchmarks for Cloud, Containers, Kubernetes, and Infrastructure-as-Code (IaC) hardening.
```

## Assessment Prompt (Exact Verbatim Text)
```text
Audit all Infrastructure-as-Code, container, and CI/CD definitions (Terraform, CloudFormation, Kubernetes YAML, Helm, Dockerfiles, GitHub Actions/GitLab CI): flag root containers, unpinned base images or actions, wildcard IAM permissions, public storage/network exposure, unencrypted volumes, and CI script-injection vectors.
```
