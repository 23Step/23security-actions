import { createHash } from "node:crypto";

export type ProfileCategory =
  | "Accreditation & Baseline"
  | "Government & Public Sector"
  | "Financial & Threat-Led (TLPT)"
  | "Enterprise & Regulatory"
  | "Application & AI-Specific";

export interface TestingProfile {
  readonly id: string;
  readonly name: string;
  readonly category: ProfileCategory;
  readonly version: "1.0.0";
  readonly focusArea: string;
  readonly methodologyDisclaimer: string;
  readonly rigorWeight: number;
  readonly controlDomains: readonly string[];
  readonly systemPrompt: string;
  readonly assessmentPrompt: string;
  readonly githubPromptPath: string;
}

export const ACTION_VERSION = "v1.0.0" as const;

export const METHODOLOGY_DISCLAIMER =
  "Methodology-aligned automated AI security assessment simulating the technical scope and rigor of this standard. Does not claim legal equivalence to human-accredited certifications where regulators mandate accredited human assessors.";

const BASE_SYSTEM_DIRECTIVE = [
  "You are an independent, read-only security assessor executing a 23Security V1.0 methodology-aligned codebase audit inside an isolated GitHub-hosted runner.",
  "Evaluate the repository strictly from the provided read-only source snapshot. Do not assume unverified runtime compensating controls.",
  "Classify every confirmed technical finding into exactly one severity tier: critical, high, medium, low, or info.",
  "Output structured JSON containing: (1) severityCounts {critical, high, medium, low, info}, (2) domainCoverageScore (0-100), (3) confidenceScore (0-100), and (4) privateFindings[] strictly for the customer's private compliance repository.",
  "Never fabricate findings; cite exact evidence only inside privateFindings (which are strictly isolated from the public attestation payload).",
].join(" ");

function defineProfile(input: Omit<TestingProfile, "version" | "methodologyDisclaimer" | "githubPromptPath">): TestingProfile {
  return Object.freeze({
    ...input,
    version: "1.0.0",
    methodologyDisclaimer: METHODOLOGY_DISCLAIMER,
    githubPromptPath: `profiles/v1.0.0/${input.id}.md`,
  });
}

export const TESTING_PROFILES: readonly TestingProfile[] = Object.freeze([
  // 1. Accreditation & Baseline
  defineProfile({
    id: "crest",
    name: "CREST",
    category: "Accreditation & Baseline",
    focusArea: "General technical security assurance, OWASP/PTES-aligned web, API, and auth testing.",
    rigorWeight: 1.0,
    controlDomains: [
      "Authentication & Session Integrity",
      "Access Control & Authorization Boundaries",
      "Web & API Injection Resistance",
      "Cryptography & Secret Hygiene",
      "Error Handling & Security Headers",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: CREST technical security assurance (OWASP + PTES).`,
    assessmentPrompt:
      "Perform a CREST-aligned technical code review across web endpoints, APIs, authentication, session lifecycle, authorization enforcement, input validation, injection sinks (SQL/NoSQL/OS/SSRF/XSS/CSRF), cryptographic primitives, secret storage, and security headers.",
  }),

  // 2. Government & Public Sector
  defineProfile({
    id: "fedramp-3pao",
    name: "FedRAMP 3PAO",
    category: "Government & Public Sector",
    focusArea: "US federal cloud controls, boundary isolation, FIPS/crypto hygiene, and access control rigor.",
    rigorWeight: 1.15,
    controlDomains: [
      "AC — Access Control & Least Privilege",
      "AU — Tamper-Evident Audit Logging",
      "IA — Multi-Factor & Phishing-Resistant Auth",
      "SC — Boundary Isolation & FIPS 140-3 Crypto Hygiene",
      "SI — System & Information Integrity",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: FedRAMP 3PAO (NIST SP 800-53 Rev 5 cloud controls).`,
    assessmentPrompt:
      "Assess the codebase against FedRAMP 3PAO technical expectations: strict tenant/boundary isolation, FIPS-approved cryptographic algorithms and TLS enforcement, least-privilege RBAC/ABAC, audit logging completeness without credential leakage, and supply-chain dependency integrity.",
  }),
  defineProfile({
    id: "ncsc-check",
    name: "NCSC CHECK",
    category: "Government & Public Sector",
    focusArea: "UK public-sector and government system security baselines.",
    rigorWeight: 1.1,
    controlDomains: [
      "UK Public Sector Auth & Protective Monitoring",
      "Lateral Movement & Privilege Escalation Paths",
      "Data Classification & Boundary Segregation",
      "Hardened Configuration & Secure Defaults",
      "Cryptographic & Transport Baselines",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: UK NCSC CHECK technical health check baseline.`,
    assessmentPrompt:
      "Evaluate the repository against NCSC CHECK technical assurance expectations: exploitable privilege escalation paths, insecure default configurations, weak TLS/crypto choices, public-facing API exposure, protective monitoring coverage, and sensitive data segregation.",
  }),
  defineProfile({
    id: "nist-sp-800-115",
    name: "NIST SP 800-115",
    category: "Government & Public Sector",
    focusArea: "Technical security testing and assessment methodology.",
    rigorWeight: 1.05,
    controlDomains: [
      "Attack Surface Discovery & Exposure",
      "Target Vulnerability Verification",
      "Credential & Secret Management",
      "Network & Service Trust Boundaries",
      "Remediation Verifiability",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: NIST SP 800-115 Technical Guide to Information Security Testing and Assessment.`,
    assessmentPrompt:
      "Systematically review code-level attack surfaces, authentication/authorization defects, input validation bypasses, unsafe deserialization, dependency vulnerabilities, and exposed administrative interfaces following NIST SP 800-115 technical examination rigor.",
  }),

  // 3. Financial & Threat-Led (TLPT)
  defineProfile({
    id: "tiber-eu",
    name: "TIBER-EU",
    category: "Financial & Threat-Led (TLPT)",
    focusArea: "EU intelligence-led red teaming and critical-function attack paths.",
    rigorWeight: 1.2,
    controlDomains: [
      "Critical Function Chained Attack Paths",
      "Identity & Federation Compromise Scenarios",
      "Payment / Settlement Integrity Controls",
      "Detection Evasion & Telemetry Blind Spots",
      "Blast-Radius Containment & Segmentation",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: TIBER-EU Threat Intelligence-Based Ethical Red Teaming.`,
    assessmentPrompt:
      "Model sophisticated threat-actor attack paths targeting critical business functions: chain authentication bypasses, SSRF/cloud metadata pivot vectors, CI/CD or webhook spoofing, transaction tampering, and telemetry blind spots that could enable covert persistence or financial manipulation.",
  }),
  defineProfile({
    id: "dora-tlpt",
    name: "DORA TLPT",
    category: "Financial & Threat-Led (TLPT)",
    focusArea: "EU Digital Operational Resilience Act threat-led testing and ICT resilience.",
    rigorWeight: 1.2,
    controlDomains: [
      "ICT Critical Function Continuity & Fail-Closed Design",
      "Third-Party / Supply-Chain Dependency Risk",
      "Threat-Led Adversarial Exploitation Chains",
      "Incident Detection, Auditability & Recovery Hooks",
      "Data Integrity & Non-Repudiation",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: EU DORA Threat-Led Penetration Testing (TLPT) & ICT resilience.`,
    assessmentPrompt:
      "Examine critical ICT workflows for threat-led compromise scenarios, fail-open error paths, missing rate limiting / circuit breakers, third-party integration trust flaws, webhook/API forgery, and gaps in operational resilience and tamper-evident incident logging.",
  }),
  defineProfile({
    id: "cbest",
    name: "CBEST",
    category: "Financial & Threat-Led (TLPT)",
    focusArea: "UK financial sector threat-led adversarial simulation.",
    rigorWeight: 1.2,
    controlDomains: [
      "Adversarial Chokepoints & Crown-Jewel Protection",
      "Privileged Access & Dual-Control Enforcement",
      "Financial Messaging & Ledger Tamper Resistance",
      "Exfiltration Channels & Egress Controls",
      "Defensive Monitoring Fidelity",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: Bank of England / FCA CBEST intelligence-led adversarial simulation.`,
    assessmentPrompt:
      "Simulate advanced persistent threat objectives against financial-grade systems: identify crown-jewel data paths, single-actor bypasses of dual control, weak cryptographic binding on financial state transitions, covert exfiltration sinks, and missing security telemetry.",
  }),
  defineProfile({
    id: "pci-dss-qsa",
    name: "PCI DSS / QSA",
    category: "Financial & Threat-Led (TLPT)",
    focusArea: "Cardholder data environment (CDE) segmentation, payment flows, and Req 11.4 coverage.",
    rigorWeight: 1.15,
    controlDomains: [
      "CDE Segmentation & PAN/SAD Zero-Leakage",
      "Payment Flow Integrity & Webhook Verification",
      "Req 6 Secure Coding & Req 11.4 Penetration Coverage",
      "Strong Cryptography & Key Management (Req 3/4)",
      "Access Control & Audit Trail Protection (Req 7/8/10)",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: PCI DSS v4.0.1 / QSA technical review including Req 6 and Req 11.4.`,
    assessmentPrompt:
      "Audit payment and cardholder data flows for CDE isolation violations, accidental logging or persistence of PAN/CVV/sensitive authentication data, unsigned payment webhooks, price/amount tampering, weak encryption or key reuse, and client-side script integrity (Req 6.4.3 / 11.6.1).",
  }),
  defineProfile({
    id: "icast",
    name: "iCAST",
    category: "Financial & Threat-Led (TLPT)",
    focusArea: "Hong Kong financial sector intelligence-led cyber attack simulation.",
    rigorWeight: 1.15,
    controlDomains: [
      "HKMA Cyber Resilience Threat Scenarios",
      "High-Value Transaction Authorization & Anti-Replay",
      "API Gateway & Mobile/Web Client Trust Boundaries",
      "Credential Stuffing & Session Hijacking Defenses",
      "Sensitive Data Exfiltration Prevention",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: HKMA iCAST intelligence-led cyber attack simulation.`,
    assessmentPrompt:
      "Evaluate the application under HKMA iCAST adversarial scenarios: high-value transaction replay or parameter manipulation, weak MFA/step-up binding, API authorization bypass (BOLA/BFLA), token leakage, and unmonitored bulk data export paths.",
  }),
  defineProfile({
    id: "star-fs",
    name: "STAR-FS",
    category: "Financial & Threat-Led (TLPT)",
    focusArea: "CREST financial services threat-led assessment methodology.",
    rigorWeight: 1.15,
    controlDomains: [
      "Financial Business Logic & Race Condition Flaws",
      "Multi-Stage Exploitation Chaining",
      "Identity Federation & OAuth/OIDC Hardening",
      "Audit Non-Repudiation & Ledger Invariants",
      "Third-Party API & Webhook Trust Enforcement",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: CREST STAR-FS financial services threat-led testing.`,
    assessmentPrompt:
      "Assess financial-service code paths for TOCTOU/race conditions on balance or credit updates, OAuth/OIDC claim spoofing, insecure cryptographic signatures, cross-tenant leakage, and exploitable multi-step business-logic attacks.",
  }),

  // 4. Enterprise & Regulatory
  defineProfile({
    id: "soc2-type2",
    name: "SOC 2 (Type II)",
    category: "Enterprise & Regulatory",
    focusArea: "Trust Services Criteria (Security, Availability, Confidentiality) logic and access checks.",
    rigorWeight: 1.0,
    controlDomains: [
      "CC6 — Logical Access & Tenant Isolation",
      "CC7 — System Operations & Security Monitoring",
      "CC8 — Change & Dependency Integrity",
      "A1 — Availability & Resource Exhaustion Controls",
      "C1 — Confidentiality & Data Minimization",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: AICPA SOC 2 Type II Trust Services Criteria (Security, Availability, Confidentiality).`,
    assessmentPrompt:
      "Verify technical implementation of SOC 2 Trust Services Criteria: tenant data isolation, RBAC/least-privilege checks on every route, encryption in transit/at rest, secret hygiene, audit logging of security events, denial-of-service safeguards, and confidential data redaction.",
  }),
  defineProfile({
    id: "iso-27001",
    name: "ISO/IEC 27001",
    category: "Enterprise & Regulatory",
    focusArea: "Annex A technical controls, secure development, and cryptography checks.",
    rigorWeight: 1.0,
    controlDomains: [
      "A.8.2 / A.8.3 — Privileged Access & Information Restriction",
      "A.8.24 — Cryptographic Controls & Key Lifecycle",
      "A.8.25–A.8.28 — Secure SDLC & Secure Coding",
      "A.8.15 — Logging & Clock/Event Integrity",
      "A.8.20 / A.8.22 — Network & Service Segregation",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: ISO/IEC 27001:2022 Annex A technological controls.`,
    assessmentPrompt:
      "Evaluate technical adherence to ISO/IEC 27001:2022 Annex A controls: secure coding practices, cryptographic algorithm and key-handling hygiene, privileged operation authorization, input/output sanitization, secure configuration defaults, and tamper-resistant audit logging.",
  }),
  defineProfile({
    id: "hipaa",
    name: "HIPAA",
    category: "Enterprise & Regulatory",
    focusArea: "ePHI data handling, authorization boundaries, and audit-logging checks.",
    rigorWeight: 1.1,
    controlDomains: [
      "ePHI Minimum-Necessary & Access Isolation",
      "ePHI Zero-Leakage in Logs, Errors & Caches",
      "Encryption at Rest & in Transit (§164.312(a)/(e))",
      "Audit Controls & Access Accountability (§164.312(b))",
      "Authentication & Session Timeout Controls",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: HIPAA Security Rule technical safeguards (§164.312).`,
    assessmentPrompt:
      "Inspect all data flows that could touch ePHI: verify object-level authorization (IDOR/BOLA prevention), ensure ePHI is never written to logs, URLs, error messages, or unencrypted caches, check encryption controls, session timeouts, and comprehensive access audit logging.",
  }),
  defineProfile({
    id: "nis2",
    name: "NIS2",
    category: "Enterprise & Regulatory",
    focusArea: "EU essential/important entity vulnerability handling and supply-chain security.",
    rigorWeight: 1.05,
    controlDomains: [
      "Supply-Chain & Dependency Pinning Integrity",
      "Vulnerability Handling & Fail-Safe Architecture",
      "Cryptographic & Multi-Factor Authentication Hygiene",
      "Network Exposure & Boundary Defenses",
      "Incident Telemetry & Forensic Readiness",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: EU NIS2 Directive (Art. 21) cybersecurity risk-management technical controls.`,
    assessmentPrompt:
      "Review the repository for NIS2 Art. 21 technical security controls: unpinned or vulnerable supply-chain dependencies, CI/CD script injection, weak authentication/crypto, exposed internal services, insecure error handling, and gaps in security event logging.",
  }),

  // 5. Application & AI-Specific
  defineProfile({
    id: "owasp-asvs",
    name: "OWASP ASVS",
    category: "Application & AI-Specific",
    focusArea: "Deep application security verification (L1/L2/L3) across auth, session, and input validation.",
    rigorWeight: 1.1,
    controlDomains: [
      "V2/V3 — Authentication & Session Management",
      "V4 — Access Control (BOLA/BFLA/CORS/CSRF)",
      "V5 — Validation, Sanitization & Encoding",
      "V6/V7 — Stored Cryptography & Error/Log Security",
      "V12/V13 — File Handling, API & SSRF Defenses",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: OWASP ASVS v4/v5 (L1/L2/L3 deep application security verification).`,
    assessmentPrompt:
      "Execute a deep OWASP ASVS code verification covering authentication strength, constant-time comparisons, session fixation/invalidation, granular authorization checks, parameterized queries, output encoding, cryptographic AEAD usage, SSRF protections, and safe file upload/path handling.",
  }),
  defineProfile({
    id: "owasp-llm-agentic",
    name: "OWASP LLM & Agentic",
    category: "Application & AI-Specific",
    focusArea: "Prompt injection, tool-use abuse, data exfiltration, and insecure plugin/MCP boundaries.",
    rigorWeight: 1.15,
    controlDomains: [
      "LLM01 — Direct & Indirect Prompt Injection Defenses",
      "LLM02/06 — Sensitive Information Disclosure & Output Sanitization",
      "ASI — Excessive Agency, Tool-Use Abuse & Confused Deputy",
      "MCP & Plugin Trust Boundaries, SSRF & Sandbox Isolation",
      "Model Output Validation & Unbounded Consumption Controls",
    ],
    systemPrompt: `${BASE_SYSTEM_DIRECTIVE} Methodology lens: OWASP Top 10 for LLM Applications & OWASP Agentic Security Initiative (ASI).`,
    assessmentPrompt:
      "Audit AI/LLM and agentic code paths for prompt injection sinks, untrusted data concatenated into system instructions, overly permissive tool/MCP invocations without human/policy approval, command/SQL execution from unvalidated LLM outputs, cross-tenant RAG leakage, and unbounded token/loop DoS vectors.",
  }),
]);

export const PROFILES_BY_ID: Readonly<Record<string, TestingProfile>> = Object.freeze(
  Object.fromEntries(TESTING_PROFILES.map((p) => [p.id, p])),
);

export function getTestingProfile(id: string): TestingProfile {
  const profile = PROFILES_BY_ID[id];
  if (!profile) {
    throw new Error(
      `Unknown testing profile "${id}". Valid profiles: ${TESTING_PROFILES.map((p) => p.id).join(", ")}`,
    );
  }
  return profile;
}

export function computePromptDigest(profile: TestingProfile): string {
  const canonical = JSON.stringify({
    id: profile.id,
    version: profile.version,
    rigorWeight: profile.rigorWeight,
    controlDomains: profile.controlDomains,
    systemPrompt: profile.systemPrompt,
    assessmentPrompt: profile.assessmentPrompt,
  });
  return `sha256:${createHash("sha256").update(canonical, "utf8").digest("hex")}`;
}

export function renderProfileMarkdown(profile: TestingProfile): string {
  const digest = computePromptDigest(profile);
  return `# ${profile.name} (\`${profile.id}\`) — v${profile.version}

> **Compliance Positioning:** ${profile.methodologyDisclaimer}

| Field | Value |
| :--- | :--- |
| **Profile ID** | \`${profile.id}\` |
| **Category** | ${profile.category} |
| **Version** | \`v${profile.version}\` |
| **Rigor Weight** | \`${profile.rigorWeight}\` |
| **Prompt SHA-256 Digest** | \`${digest}\` |

## Focus Area
${profile.focusArea}

## Control Domains
${profile.controlDomains.map((d) => `- ${d}`).join("\n")}

## System Prompt (Exact Verbatim Text)
\`\`\`text
${profile.systemPrompt}
\`\`\`

## Assessment Prompt (Exact Verbatim Text)
\`\`\`text
${profile.assessmentPrompt}
\`\`\`
`;
}
