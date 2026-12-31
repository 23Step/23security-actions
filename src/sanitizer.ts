import { z } from "zod";
import { APPROVED_MODEL_IDS, getApprovedModelSpec } from "./models.js";
import { SeverityCountsSchema } from "./scoring.js";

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
    modelId: z.enum(["gemini-neon xhard", "opus 5.6 max", "Astra 6.3 max"]),
    score: z.number().int().min(0).max(950),
    maxScore: z.literal(950),
    grade: z.enum(["A+", "A", "B", "C", "D", "F"]),
    severityCounts: SeverityCountsSchema,
    domainCoverageScore: z.number().int().min(0).max(100),
    tokenUsage: TokenUsageSchema,
    evaluatedAt: z.string().datetime(),
  })
  .strict();

export const SanitizedRunPayloadSchema = z
  .object({
    schemaVersion: z.literal("23sec.run.v1"),
    companySlug: z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}$/),
    repositoryId: z.string().regex(/^\d+$/),
    commitSha: z.string().regex(/^[a-f0-9]{40}$/),
    actionVersion: z.string().regex(/^v\d+\.\d+\.\d+$/),
    profiles: z.array(ProfileRunRefSchema).min(1).max(16),
    scopeStats: z
      .object({
        filesAnalyzed: z.number().int().min(0).max(500000),
        totalBytesAnalyzed: z.number().int().min(0),
      })
      .strict(),
    modelResults: z.array(SanitizedModelAttestationSchema).min(1).max(3),
  })
  .strict();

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
