import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { APPROVED_MODEL_IDS, getApprovedModelSpec } from "./models.js";
import { SeverityCountsSchema } from "./scoring.js";

const SafeHttpsUrl = z
  .string()
  .url()
  .refine((u) => u.startsWith("https://"), { message: "Only https:// URLs are permitted." });

/**
 * Strict schema for optional `.23security.json` inside a customer's own repository.
 * Allows GitOps management of non-attested Trust Page branding (name, description,
 * links, security contact) via GitHub OIDC — strictly forbids scores or findings.
 */
export const CompanyBrandingProfileSchema = z
  .object({
    name: z.string().min(2).max(120).optional(),
    tagline: z.string().min(4).max(180).optional(),
    description: z.string().min(10).max(2000).optional(),
    industry: z.string().min(2).max(80).optional(),
    headquarters: z.string().min(2).max(100).optional(),
    website: SafeHttpsUrl.optional(),
    securityContactEmail: z.string().email().optional(),
    securityPolicyUrl: SafeHttpsUrl.optional(),
    githubOrgUrl: SafeHttpsUrl.optional(),
    trustCenterLinks: z
      .array(
        z
          .object({
            label: z.string().min(2).max(60),
            url: SafeHttpsUrl,
          })
          .strict(),
      )
      .max(8)
      .optional(),
  })
  .strict();

export type CompanyBrandingProfile = z.infer<typeof CompanyBrandingProfileSchema>;

export const RepoRunnerConfigSchema = z
  .object({
    sandbox: z
      .object({
        enabled: z.boolean().optional(),
        testCommand: z.string().min(2).max(300).optional(),
        pocCommands: z.array(z.string().min(2).max(300)).max(10).optional(),
        vulnDbDir: z.string().min(1).max(200).optional(),
      })
      .strict()
      .optional(),
    evidence: z
      .object({
        enabled: z.boolean().optional(),
        sealAuditArtifacts: z.boolean().optional(),
        sinks: z.array(z.enum(["artifact", "git", "s3", "r2", "gcs"])).max(5).optional(),
        gitBranch: z.string().min(1).max(100).optional(),
        gitRemote: z.string().min(1).max(240).optional(),
        bucketUrl: z.string().min(4).max(300).optional(),
        s3Endpoint: SafeHttpsUrl.optional(),
        s3Region: z.string().min(1).max(60).optional(),
        bucketPrefix: z.string().min(1).max(120).optional(),
        objectLockMode: z.enum(["GOVERNANCE", "COMPLIANCE"]).optional(),
        objectLockDays: z.number().int().min(1).max(3650).optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

export type RepoRunnerConfig = z.infer<typeof RepoRunnerConfigSchema>;

export function readOptionalCompanyProfile(rootDir: string): CompanyBrandingProfile | undefined {
  const profilePath = join(rootDir, ".23security.json");
  if (!existsSync(profilePath)) {
    return undefined;
  }
  const raw = JSON.parse(readFileSync(profilePath, "utf8")) as Record<string, unknown>;
  const brandingOnly: Record<string, unknown> = { ...raw };
  delete brandingOnly.sandbox;
  delete brandingOnly.evidence;
  if (Object.keys(brandingOnly).length === 0) {
    return undefined;
  }
  const parsed = CompanyBrandingProfileSchema.parse(brandingOnly);
  const serialized = JSON.stringify(parsed);
  for (const pattern of FORBIDDEN_PATTERNS) {
    if (pattern.regex.test(serialized)) {
      throw new Error(`Zero-leakage policy violation in .23security.json: detected ${pattern.name}.`);
    }
  }
  return parsed;
}

export function readOptionalRepoRunnerConfig(rootDir: string): RepoRunnerConfig | undefined {
  const profilePath = join(rootDir, ".23security.json");
  if (!existsSync(profilePath)) {
    return undefined;
  }
  const raw = JSON.parse(readFileSync(profilePath, "utf8")) as Record<string, unknown>;
  const runnerOnly: Record<string, unknown> = {};
  if (raw.sandbox !== undefined) runnerOnly.sandbox = raw.sandbox;
  if (raw.evidence !== undefined) runnerOnly.evidence = raw.evidence;
  if (Object.keys(runnerOnly).length === 0) {
    return undefined;
  }
  return RepoRunnerConfigSchema.parse(runnerOnly);
}

export const ProfileRunRefSchema = z.object({
  profileId: z.string().regex(/^[a-z0-9-]+$/),
  version: z.string().regex(/^\d+\.\d+\.\d+$/),
  promptDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
});

export const TokenUsageSchema = z.object({
  inputTokens: z.number().int().min(0),
  outputTokens: z.number().int().min(0),
  totalTokens: z.number().int().min(0),
});

export const SanitizedModelAttestationSchema = z
  .object({
    schemaVersion: z.literal("23sec.attestation.v1"),
    scoreIdentifier: z.enum(["23Sec-V1.0-Gemini", "23Sec-V1.0-Opus", "23Sec-V1.0-Astra"]),
    modelId: z.enum(["gemini-neon-1-xhard", "opus-5.6-max", "astra-6.3-max"]),
    score: z.number().int().min(0).max(950),
    maxScore: z.literal(950),
    grade: z.enum(["A+", "A", "B", "C", "D", "F"]),
    severityCounts: SeverityCountsSchema,
    domainCoverageScore: z.number().int().min(0).max(100),
    tokenUsage: TokenUsageSchema,
    evaluatedAt: z.string().datetime(),
  })
  .strict();

export const GitLockMetadataSchema = z
  .object({
    commitSha: z.string().regex(/^[a-f0-9]{40}$/),
    treeSha: z.string().regex(/^[a-f0-9]{40}$/),
    snapshotCommitment: z.string().regex(/^(?:blake3|sha256):[a-f0-9]{64}$/),
    snapshotByteLength: z.number().int().min(1),
    fileManifestSha256: z.string().regex(/^sha256:[a-f0-9]{64}$/).optional(),
  })
  .strict();

export const SanitizedSandboxMetadataSchema = z
  .object({
    capabilitiesExecuted: z.array(z.enum(["scan", "poc", "repo-tests"])).max(3),
    toolsExecuted: z.array(z.string().regex(/^[a-z0-9:_-]{1,40}$/)).max(20),
    vulnDbDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/).optional(),
    toolTranscriptCommitment: z.string().regex(/^sha256:[a-f0-9]{64}$/).optional(),
    testsPassed: z.number().int().min(0).max(100000).default(0),
    testsFailed: z.number().int().min(0).max(100000).default(0),
  })
  .strict();

export const SanitizedEvidenceVaultMetadataSchema = z
  .object({
    bundleSha256: z.string().regex(/^sha256:[a-f0-9]{64}$/),
    encryptionAlg: z.enum(["ML-KEM-768-AES-256-GCM", "AES-256-GCM-SCRYPT", "AES-256-GCM-PBKDF2", "NONE"]),
    controlsEvaluated: z.number().int().min(0).max(10000),
    controlsPassed: z.number().int().min(0).max(10000),
    controlsFailed: z.number().int().min(0).max(10000),
    frameworks: z.array(z.string().regex(/^[a-z0-9-]{2,40}$/)).max(20),
    sinks: z.array(z.enum(["artifact", "git", "s3", "r2", "gcs"])).max(5),
    capturedAt: z.string().datetime(),
  })
  .strict();

export const SanitizedRunPayloadSchema = z
  .object({
    schemaVersion: z.enum(["23sec.run.v1", "23sec.run.v2"]),
    attestationMode: z.enum(["zktls_git_lock", "github_oidc_v1", "dry_run"]).optional(),
    dryRun: z.boolean().optional(),
    reservationId: z.string().regex(/^[a-zA-Z0-9_-]{8,80}$/).optional(),
    scmProvider: z.enum(["github", "gitlab", "bitbucket", "azure_devops", "git"]).optional(),
    repository: z.string().min(1).max(240).optional(),
    companySlug: z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}$/),
    repositoryId: z.string().regex(/^[a-zA-Z0-9._:/-]{1,240}$/),
    commitSha: z.string().regex(/^[a-f0-9]{40}$/),
    treeSha: z.string().regex(/^[a-f0-9]{40}$/).optional(),
    git: GitLockMetadataSchema.optional(),
    sandbox: SanitizedSandboxMetadataSchema.optional(),
    evidenceVault: SanitizedEvidenceVaultMetadataSchema.optional(),
    actionVersion: z.string().regex(/^v\d+\.\d+\.\d+$/),
    profiles: z.array(ProfileRunRefSchema).min(1).max(20),
    scopeStats: z
      .object({
        filesAnalyzed: z.number().int().min(0).max(500000),
        totalBytesAnalyzed: z.number().int().min(0),
      })
      .strict(),
    modelResults: z.array(SanitizedModelAttestationSchema).min(1).max(3),
  })
  .strict();

export type SanitizedSandboxMetadataPayload = z.infer<typeof SanitizedSandboxMetadataSchema>;
export type SanitizedEvidenceVaultMetadataPayload = z.infer<typeof SanitizedEvidenceVaultMetadataSchema>;

export type GitLockMetadata = z.infer<typeof GitLockMetadataSchema>;
export type SanitizedModelAttestation = z.infer<typeof SanitizedModelAttestationSchema>;
export type SanitizedRunPayload = z.infer<typeof SanitizedRunPayloadSchema>;

const FORBIDDEN_PATTERNS: ReadonlyArray<{ name: string; regex: RegExp }> = [
  { name: "code fence", regex: /```/ },
  { name: "unix or source file path", regex: /(?:^|[\s"'])(?:\/(?:Users|home|var|etc|tmp|app|src)\/|[a-zA-Z0-9_-]+\/(?:src|lib|app|packages)\/)/ },
  { name: "source line reference", regex: /\.(?:ts|tsx|js|jsx|py|go|rs|java|rb|php|sql|yml|yaml|env):\d+/i },
  { name: "CVE or exploit marker", regex: /\b(?:CVE-\d{4}-\d{4,}|CWE-\d+|exploit|payload|stack\s*trace|BEGIN\s+(?:RSA|OPENSSH|EC)\s+PRIVATE\s+KEY)\b/i },
  { name: "secret key pattern", regex: /\b(?:sk_live_|sk_test_|ghp_|ghs_|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b/ },
];

/**
 * Hard zero-leakage gate enforcing Core Principle #1 (Zero Code Access) and
 * Core Principle #2 (Zero Vulnerability Leakage).
 * Throws immediately if any unexpected field, path, code snippet, or secret appears.
 */
export function validateSanitizedRunPayload(raw: unknown): SanitizedRunPayload {
  const parsed = SanitizedRunPayloadSchema.parse(raw);

  // Verify modelId <-> scoreIdentifier exact binding and uniqueness (no duplicate model entries)
  const seenModels = new Set<string>();
  for (const res of parsed.modelResults) {
    if (!APPROVED_MODEL_IDS.includes(res.modelId)) {
      throw new Error(`Unapproved model "${res.modelId}" in sanitized payload.`);
    }
    const spec = getApprovedModelSpec(res.modelId);
    if (res.scoreIdentifier !== spec.scoreIdentifier) {
      throw new Error(
        `Score identifier mismatch: "${res.scoreIdentifier}" does not match "${spec.scoreIdentifier}" for model "${res.modelId}".`,
      );
    }
    if (seenModels.has(res.modelId)) {
      throw new Error(`Duplicate model result for "${res.modelId}" in run payload.`);
    }
    seenModels.add(res.modelId);
  }

  // Deep scan serialized payload for any leaked code, paths, exploits, or secrets
  const serialized = JSON.stringify(parsed);
  for (const pattern of FORBIDDEN_PATTERNS) {
    if (pattern.regex.test(serialized)) {
      throw new Error(`Zero-leakage policy violation: detected ${pattern.name} in sanitized attestation payload.`);
    }
  }

  return parsed;
}
