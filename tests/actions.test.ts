import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, statSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createCipheriv, randomBytes, scryptSync, webcrypto } from "node:crypto";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it, vi } from "vitest";
import {
  APPROVED_MODEL_BRANDS,
  APPROVED_MODEL_IDS,
  DEFAULT_MODELS_INPUT,
  assertUntamperedRunnerEnvironment,
  getApprovedModelSpec,
  normalizeModelId,
  resolveModelInputs,
  resolveRuntimeModelSpec,
} from "../src/models.js";
import { TESTING_PROFILES, computePromptDigest, computeRunnerCapabilities, getTestingProfile } from "../src/profiles.js";
import { GlobalScoreConsistencyError, compute23SecScore } from "../src/scoring.js";
import { readOptionalCompanyProfile, readOptionalRepoRunnerConfig, validateSanitizedRunPayload } from "../src/sanitizer.js";
import { readRepositoryReadOnly } from "../src/repo-reader.js";
import {
  composePromptSnapshotBody,
  computeBlindedBlake3Commitment,
  encodeSnapshotForJsonPrompt,
  normalizeGitRepositoryUrl,
  readGitTreeReadOnly,
  verifyGitRepositoryAgainstOpening,
} from "../src/git-snapshot.js";
import {
  buildSanitizedSandboxEnv,
  detectDefaultRepoTestCommand,
  parseSafeSandboxCommand,
  runIsolatedSandboxChecks,
  runIsolatedSandboxChecksAsync,
  validateSafePocScript,
  verifyToolTranscriptOpening,
} from "../src/sandbox.js";
import { proposeLlmSandboxChecks } from "../src/sandbox-planner.js";
import {
  SCRYPT_HARDENED_PARAMS,
  buildSanitizedEvidenceVaultMetadata,
  collectComplianceEvidence,
  extractEvidenceVaultToDirectory,
  generateEvidenceKeyPair,
  openEvidenceVault,
  sealEvidenceVault,
  type SealedEvidenceVaultEnvelope,
} from "../src/evidence.js";
import {
  buildEphemeralGitAuthEnv,
  deliverEvidenceVaultToSinks,
  parseEvidenceBucketTarget,
  pushEvidenceVaultToBucket,
  pushEvidenceVaultToGitBranch,
} from "../src/evidence-sink.js";
import {
  assertSafeHttpsEndpointUrl,
  assertSafePublicHostname,
  encodeUrlPathSegments,
  formatGitHubOutputLine,
  gitSafeDirArgs,
  resolveSafeVaultExtractPath,
  validateEvidenceGitBranch,
  validateEvidenceGitRemote,
  validateGitHubOutputRunId,
  validateGitHubOutputStatus,
} from "../src/security-utils.js";
import {
  computeSystemPromptSha256,
  detectRunnerAuth,
  type SignedZkTlsReceipt,
} from "../src/zktls.js";
import {
  DryRunNoOpEvaluator,
  executeAttestationRun,
  ModelEvaluator,
  OfficialProviderEvaluator,
  releasePlatformCreditReservation,
  runPlatformPreflightCheck,
  ZkTlsProverEvaluator,
} from "../src/runner/engine.js";
import {
  canonicalJson,
  SignedAttestationBundle,
  verifySignedAttestationBundle,
} from "../src/crypto.js";

describe("23security-actions core security guarantees", () => {
  it("publishes all 20 versioned methodology-aligned profiles (including DevSecOps/Quality standards) with deterministic SHA-256 digests and runner capabilities", () => {
    expect(TESTING_PROFILES).toHaveLength(20);
    const ids = new Set(TESTING_PROFILES.map((p) => p.id));
    expect(ids.size).toBe(20);
    for (const newId of ["cwe-top-25", "iso-25010", "cis-iac", "nist-ssdf"]) {
      expect(ids.has(newId)).toBe(true);
    }
    expect(computeRunnerCapabilities([getTestingProfile("iso-25010")])).toEqual(["scan", "repo-tests"]);
    expect(computeRunnerCapabilities([getTestingProfile("cwe-top-25")])).toEqual(["scan", "poc"]);
    expect(computeRunnerCapabilities([getTestingProfile("cis-iac")])).toEqual(["scan"]);
    expect(computeRunnerCapabilities([getTestingProfile("nist-ssdf")])).toEqual(["scan", "repo-tests"]);
    for (const profile of TESTING_PROFILES) {
      expect(profile.version).toBe("1.0.0");
      expect(profile.runnerCapabilities.length).toBeGreaterThanOrEqual(1);
      expect(profile.methodologyDisclaimer).toContain("Methodology-aligned");
      expect(computePromptDigest(profile)).toMatch(/^sha256:[a-f0-9]{64}$/);
    }
  });

  it("strictly enforces brand-only runner inputs (gemini, opus, astra, '*') while preserving canonical/legacy bundle lookups", () => {
    expect(APPROVED_MODEL_IDS).toEqual(["gemini-neon-1-xhard", "opus-5.6-max", "astra-6.3-max"]);
    expect(APPROVED_MODEL_BRANDS).toEqual(["gemini", "opus", "astra"]);
    expect(DEFAULT_MODELS_INPUT).toBe("gemini,opus,astra");

    // Canonical versioned IDs & brand selectors resolve specs for execution & verification
    expect(getApprovedModelSpec("gemini-neon-1-xhard").scoreIdentifier).toBe("23Sec-V1.0-Gemini");
    expect(getApprovedModelSpec("opus-5.6-max").scoreIdentifier).toBe("23Sec-V1.0-Opus");
    expect(getApprovedModelSpec("astra-6.3-max").scoreIdentifier).toBe("23Sec-V1.0-Astra");
    expect(getApprovedModelSpec("gemini").modelId).toBe("gemini-neon-1-xhard");
    expect(getApprovedModelSpec("opus").modelId).toBe("opus-5.6-max");
    expect(getApprovedModelSpec("astra").modelId).toBe("astra-6.3-max");

    // Runner config accepts brand selectors (case-insensitive, deduplicated) and wildcard '*'
    expect(resolveModelInputs("gemini,opus,astra")).toEqual([
      "gemini-neon-1-xhard",
      "opus-5.6-max",
      "astra-6.3-max",
    ]);
    expect(resolveModelInputs("OPUS, gemini, opus")).toEqual([
      "opus-5.6-max",
      "gemini-neon-1-xhard",
    ]);
    expect(resolveModelInputs("*")).toEqual(["gemini-neon-1-xhard", "opus-5.6-max", "astra-6.3-max"]);
    expect(resolveModelInputs(["*"])).toEqual(["gemini-neon-1-xhard", "opus-5.6-max", "astra-6.3-max"]);

    // Legacy spaced IDs still normalize for historical bundle verification
    expect(normalizeModelId("gemini-neon xhard")).toBe("gemini-neon-1-xhard");
    expect(normalizeModelId("opus 5.6 max")).toBe("opus-5.6-max");
    expect(normalizeModelId("Astra 6.3 max")).toBe("astra-6.3-max");

    // Runner config strictly rejects -latest aliases, raw versioned slugs, legacy spaced IDs, and unknown models
    expect(() => resolveModelInputs("gemini-neon-latest")).toThrow(/use brand selectors: gemini, opus, astra, or "\*"/i);
    expect(() => resolveModelInputs("opus-latest")).toThrow(/use brand selectors/i);
    expect(() => resolveModelInputs("opus-5.6-max")).toThrow(/use brand selectors/i);
    expect(() => resolveModelInputs("gemini-neon xhard")).toThrow(/use brand selectors/i);
    expect(() => resolveModelInputs("gemini,gpt-custom-local")).toThrow(/use brand selectors/i);
    expect(() => resolveModelInputs("")).toThrow(/at least one approved model brand/i);
    expect(() => getApprovedModelSpec("gpt-custom-local")).toThrow(/not approved/i);
  });

  it("rejects self-hosted runners, TLS disablement, and custom LLM base URL overrides", () => {
    expect(() =>
      assertUntamperedRunnerEnvironment({
        env: { GITHUB_ACTIONS: "true", RUNNER_ENVIRONMENT: "self-hosted" },
      }),
    ).toThrow(/self-hosted/i);

    expect(() =>
      assertUntamperedRunnerEnvironment({
        env: {
          GITHUB_ACTIONS: "true",
          RUNNER_ENVIRONMENT: "github-hosted",
          ANTHROPIC_BASE_URL: "https://evil.example.com",
        },
      }),
    ).toThrow(/custom endpoint or proxy override/i);

    expect(() =>
      assertUntamperedRunnerEnvironment({
        env: {
          GITHUB_ACTIONS: "true",
          RUNNER_ENVIRONMENT: "github-hosted",
          NODE_TLS_REJECT_UNAUTHORIZED: "0",
        },
      }),
    ).toThrow(/NODE_TLS_REJECT_UNAUTHORIZED/i);

    expect(() =>
      assertUntamperedRunnerEnvironment({
        env: { GITHUB_ACTIONS: "true", RUNNER_ENVIRONMENT: "github-hosted" },
      }),
    ).not.toThrow();
  });

  it("computes deterministic independent 0-950 UpGuard-style 23Sec scores", () => {
    const clean = compute23SecScore({
      severityCounts: { critical: 0, high: 0, medium: 0, low: 1, info: 2 },
      domainCoverageScore: 98,
      averageRigorWeight: 1.0,
    });
    expect(clean.score).toBeGreaterThanOrEqual(900);
    expect(clean.grade).toBe("A+");

    const withCritical = compute23SecScore({
      severityCounts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
      domainCoverageScore: 100,
      averageRigorWeight: 1.0,
    });
    expect(withCritical.score).toBeLessThanOrEqual(760);
  });

  it("enforces zero-vulnerability-leakage in sanitized payloads", () => {
    const baseValid = {
      schemaVersion: "23sec.run.v1",
      companySlug: "acme-corp",
      repositoryId: "123456789",
      commitSha: "a".repeat(40),
      actionVersion: "v1.0.0",
      profiles: [
        {
          profileId: "crest",
          version: "1.0.0",
          promptDigest: computePromptDigest(TESTING_PROFILES[0]),
        },
      ],
      scopeStats: { filesAnalyzed: 42, totalBytesAnalyzed: 64000 },
      modelResults: [
        {
          schemaVersion: "23sec.attestation.v1",
          scoreIdentifier: "23Sec-V1.0-Gemini",
          modelId: "gemini-neon-1-xhard",
          score: 912,
          maxScore: 950,
          grade: "A+",
          severityCounts: { critical: 0, high: 0, medium: 1, low: 2, info: 4 },
          domainCoverageScore: 96,
          tokenUsage: { inputTokens: 12000, outputTokens: 2000, totalTokens: 14000 },
          evaluatedAt: "2026-12-31T00:00:00.000Z",
        },
      ],
    };

    expect(() => validateSanitizedRunPayload(baseValid)).not.toThrow();

    // Extra vulnerability field must fail strict Zod schema
    expect(() =>
      validateSanitizedRunPayload({
        ...baseValid,
        findings: [{ file: "src/auth.ts:42", detail: "SQL injection" }],
      }),
    ).toThrow();

    // Mismatched scoreIdentifier / modelId must fail
    expect(() =>
      validateSanitizedRunPayload({
        ...baseValid,
        modelResults: [{ ...baseValid.modelResults[0], scoreIdentifier: "23Sec-V1.0-Opus" }],
      }),
    ).toThrow(/Score identifier mismatch/i);
  });

  it("reads repository read-only while excluding .env and private key files", () => {
    const dir = mkdtempSync(join(tmpdir(), "23sec-repo-"));
    try {
      mkdirSync(join(dir, "src"));
      mkdirSync(join(dir, ".23security-runner"));
      mkdirSync(join(dir, "dist-web"));
      writeFileSync(join(dir, "src", "app.ts"), "export const ok = true;\n");
      writeFileSync(join(dir, ".23security-runner", "internal.ts"), "export const runner = true;\n");
      writeFileSync(join(dir, "dist-web", "bundle.js"), "console.log('minified');\n");
      writeFileSync(join(dir, "package-lock.json"), "{}\n");
      writeFileSync(join(dir, "src", "plugin.generated.ts"), "export const gen = 1;\n");
      writeFileSync(join(dir, ".env"), "STRIPE_SECRET_KEY=sk_live_secret\n");
      writeFileSync(join(dir, "server.key"), "-----BEGIN PRIVATE KEY-----\n");

      const snap = readRepositoryReadOnly({ rootDir: dir });
      expect(snap.filesAnalyzed).toBe(1);
      expect(snap.skippedSecretFiles).toBe(2);
      expect(snap.entries[0]?.relativePath).toBe("src/app.ts");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("prioritizes production code across monorepo packages via 3-tier round-robin before tests and docs", () => {
    const dir = mkdtempSync(join(tmpdir(), "23sec-tiers-"));
    try {
      mkdirSync(join(dir, "apps", "api"), { recursive: true });
      mkdirSync(join(dir, "packages", "crypto"), { recursive: true });
      mkdirSync(join(dir, "tests"), { recursive: true });

      const pad = "x".repeat(400);
      writeFileSync(join(dir, "apps", "api", "a-big.test.ts"), pad + pad);
      writeFileSync(join(dir, "apps", "api", "auth.ts"), pad);
      writeFileSync(join(dir, "apps", "api", "routes.ts"), pad);
      writeFileSync(join(dir, "packages", "crypto", "sign.ts"), pad);
      writeFileSync(join(dir, "tests", "e2e.ts"), pad);
      writeFileSync(join(dir, "README.md"), pad);

      // Budget fits 2 files (900 bytes): should pick 1 from apps/api + 1 from packages/crypto before tests/docs
      const snap = readRepositoryReadOnly({ rootDir: dir, maxTotalBytes: 900 });
      const paths = snap.entries.map((e) => e.relativePath);
      expect(paths).toEqual(["apps/api/auth.ts", "packages/crypto/sign.ts"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("produces separate sanitized payloads and private compliance reports across all 3 models", async () => {
    const mockEvaluator: ModelEvaluator = {
      async evaluate({ model }) {
        const highCount = model.provider === "google" ? 0 : model.provider === "anthropic" ? 1 : 0;
        return {
          severityCounts: { critical: 0, high: highCount, medium: 1, low: 0, info: 0 },
          domainCoverageScore: 95,
          tokenUsage: { inputTokens: 10000, outputTokens: 1500, totalTokens: 11500 },
          privateFindings: [
            ...(highCount > 0
              ? [
                  {
                    id: "F-000",
                    severity: "high" as const,
                    domain: "Authorization",
                    title: "Missing tenant scope check on export route",
                    location: "src/api/export.ts:19",
                    description: "Export route reads orgId from query param without session binding.",
                    remediation: "Bind orgId strictly to authenticated session claim.",
                  },
                ]
              : []),
            {
              id: "F-001",
              severity: "medium",
              domain: "Authentication",
              title: "Session cookie missing SameSite=Strict",
              location: "src/auth/cookies.ts:44",
              description: "Cookie helper defaults to Lax on sensitive admin endpoint.",
              remediation: "Set SameSite=Strict on privileged cookies.",
            },
          ],
        };
      },
    };

    const output = await executeAttestationRun({
      companySlug: "23pass",
      repositoryId: "99887766",
      commitSha: "b".repeat(40),
      profileIds: ["crest", "soc2-type2", "owasp-llm-agentic"],
      modelIds: ["*"],
      snapshot: {
        filesAnalyzed: 12,
        totalBytesAnalyzed: 48000,
        skippedSecretFiles: 1,
        skippedBinaryOrLargeFiles: 0,
        entries: [{ relativePath: "src/index.ts", bytes: 24, content: "export const v = 1;\n" }],
      },
      env: { GITHUB_ACTIONS: "true", RUNNER_ENVIRONMENT: "github-hosted" },
      evaluator: mockEvaluator,
      allowLocalDryRun: true,
    });

    expect(output.sanitizedPayload.modelResults).toHaveLength(3);
    // Ensure private location NEVER appears in sanitized payload
    const sanitizedJson = JSON.stringify(output.sanitizedPayload);
    expect(sanitizedJson).not.toContain("src/auth/cookies.ts");
    expect(sanitizedJson).not.toContain("SameSite=Strict");
    // Ensure private compliance report & SARIF DO contain the detailed findings locally
    expect(output.privateComplianceReportMarkdown).toContain("src/auth/cookies.ts:44");
    expect(output.privateComplianceReportMarkdown).toContain("23Sec-V1.0-Gemini");
    expect(output.privateComplianceReportMarkdown).toContain("23Sec-V1.0-Opus");
    expect(output.privateComplianceReportMarkdown).toContain("23Sec-V1.0-Astra");

    const sarif = JSON.parse(output.privateComplianceReportSarif) as {
      version: string;
      runs: Array<{ results: Array<{ ruleId: string; locations: Array<{ physicalLocation: { artifactLocation: { uri: string }; region?: { startLine?: number } } }> }> }>;
    };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs).toHaveLength(3);
    expect(sarif.runs[0]?.results[0]?.ruleId).toBe("F-001");
    expect(sarif.runs[0]?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe("src/auth/cookies.ts");
    expect(sarif.runs[0]?.results[0]?.locations[0]?.physicalLocation.region?.startLine).toBe(44);
  });

  it("validates optional .23security.json branding profile and rejects scores or leaky fields", () => {
    const dir = mkdtempSync(join(tmpdir(), "23sec-prof-"));
    try {
      expect(readOptionalCompanyProfile(dir)).toBeUndefined();

      writeFileSync(
        join(dir, ".23security.json"),
        JSON.stringify({
          name: "Acme Cloud",
          tagline: "Zero-trust enterprise API platform",
          website: "https://acme.example.com",
          securityContactEmail: "security@acme.example.com",
          trustCenterLinks: [{ label: "Trust", url: "https://trust.acme.example.com" }],
        }),
      );
      const valid = readOptionalCompanyProfile(dir);
      expect(valid?.name).toBe("Acme Cloud");
      expect(valid?.trustCenterLinks).toHaveLength(1);

      // Must reject unknown score fields or http:// links
      writeFileSync(
        join(dir, ".23security.json"),
        JSON.stringify({ name: "Acme Cloud", score: 950 }),
      );
      expect(() => readOptionalCompanyProfile(dir)).toThrow();

      writeFileSync(
        join(dir, ".23security.json"),
        JSON.stringify({ website: "http://insecure.example.com" }),
      );
      expect(() => readOptionalCompanyProfile(dir)).toThrow();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("cryptographically verifies post-quantum ML-DSA-87 attestation bundles and rejects any tampering", async () => {
    const seed = new Uint8Array(ml_dsa87.lengths.seed ?? 32);
    webcrypto.getRandomValues(seed);
    const { publicKey, secretKey } = ml_dsa87.keygen(seed);

    const payload: SignedAttestationBundle["payload"] = {
      runId: "run_test_001",
      companySlug: "23pass",
      repositoryId: "99887766",
      commitSha: "c".repeat(40),
      actionVersion: "v1.0.0",
      scoreIdentifier: "23Sec-V1.0-Gemini",
      modelId: "gemini-neon-1-xhard",
      score: 924,
      maxScore: 950,
      grade: "A+",
      severityCounts: { critical: 0, high: 0, medium: 0, low: 2, info: 1 },
      domainCoverageScore: 97,
      tokenUsage: { inputTokens: 18000, outputTokens: 2100, totalTokens: 20100 },
      profiles: [
        { profileId: "crest", version: "1.0.0", promptDigest: computePromptDigest(TESTING_PROFILES[0]) },
      ],
      oidc: {
        issuer: "https://token.actions.githubusercontent.com",
        repositoryId: "99887766",
        sha: "c".repeat(40),
        jobWorkflowRef: "23Step/23security-actions/.github/workflows/23sec-attest.yml@refs/tags/v1.0.0",
        jobWorkflowSha: "d".repeat(40),
        runnerEnvironment: "github-hosted",
        jti: "jti-unique-123",
      },
      attestedAt: "2027-01-01T00:00:00.000Z",
    };

    const bytes = new TextEncoder().encode(canonicalJson(payload));
    const digestBuf = await webcrypto.subtle.digest("SHA-256", bytes);
    const digestHex = Array.from(new Uint8Array(digestBuf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    const sigBytes = ml_dsa87.sign(bytes, secretKey);

    const bundle: SignedAttestationBundle = {
      bundleVersion: "23sec.signed-bundle.v1",
      kid: "23sec-mldsa87-2027-v1",
      alg: "ML-DSA-87",
      payload,
      payloadSha256: `sha256:${digestHex}`,
      signature: Buffer.from(sigBytes).toString("base64url"),
    };

    const jwks = {
      keys: [
        {
          kty: "AKP" as const,
          alg: "ML-DSA-87" as const,
          pub: Buffer.from(publicKey).toString("base64url"),
          kid: "23sec-mldsa87-2027-v1",
          use: "sig" as const,
        },
      ],
    };

    const verified = await verifySignedAttestationBundle(bundle, jwks, { requirePqc: true });
    expect(verified.valid).toBe(true);
    expect(verified.isPostQuantum).toBe(true);
    expect(verified.algorithm).toBe("ML-DSA-87");
    expect(verified.errors).toEqual([]);

    // Tamper 1 score point -> must immediately fail cryptographic verification
    const tampered: SignedAttestationBundle = {
      ...bundle,
      payload: { ...bundle.payload, score: 925 },
    };
    const tamperedResult = await verifySignedAttestationBundle(tampered, jwks, { requirePqc: true });
    expect(tamperedResult.valid).toBe(false);
    expect(tamperedResult.checks.signatureValid).toBe(false);
    expect(tamperedResult.checks.payloadDigestMatches).toBe(false);
  });

  it("verifies legacy Ed25519 bundles with a deprecation warning and rejects them under requirePqc", async () => {
    const keyPair = (await webcrypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const pubJwk = await webcrypto.subtle.exportKey("jwk", keyPair.publicKey);
    const payload: SignedAttestationBundle["payload"] = {
      runId: "run_legacy_001",
      companySlug: "23pass",
      repositoryId: "99887766",
      commitSha: "c".repeat(40),
      actionVersion: "v1.0.0",
      scoreIdentifier: "23Sec-V1.0-Gemini",
      modelId: "gemini-neon xhard",
      score: 910,
      maxScore: 950,
      grade: "A+",
      severityCounts: { critical: 0, high: 0, medium: 0, low: 2, info: 1 },
      domainCoverageScore: 97,
      tokenUsage: { inputTokens: 18000, outputTokens: 2100, totalTokens: 20100 },
      profiles: [
        { profileId: "crest", version: "1.0.0", promptDigest: computePromptDigest(TESTING_PROFILES[0]) },
      ],
      oidc: {
        issuer: "https://token.actions.githubusercontent.com",
        repositoryId: "99887766",
        sha: "c".repeat(40),
        jobWorkflowRef: "23Step/23security-actions/.github/workflows/23sec-attest.yml@refs/tags/v1.0.0",
        jobWorkflowSha: "d".repeat(40),
        runnerEnvironment: "github-hosted",
        jti: "jti-legacy-123",
      },
      attestedAt: "2026-12-31T00:00:00.000Z",
    };

    const bytes = new TextEncoder().encode(canonicalJson(payload));
    const digestBuf = await webcrypto.subtle.digest("SHA-256", bytes);
    const digestHex = Array.from(new Uint8Array(digestBuf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    const sigBuf = await webcrypto.subtle.sign("Ed25519", keyPair.privateKey, bytes);

    const bundle: SignedAttestationBundle = {
      bundleVersion: "23sec.signed-bundle.v1",
      kid: "23sec-ed25519-2026-v1",
      alg: "EdDSA",
      payload,
      payloadSha256: `sha256:${digestHex}`,
      signature: Buffer.from(sigBuf).toString("base64url"),
    };

    const jwks = {
      keys: [{ kty: "OKP" as const, crv: "Ed25519" as const, x: pubJwk.x!, kid: "23sec-ed25519-2026-v1" }],
    };

    const legacyOk = await verifySignedAttestationBundle(bundle, jwks);
    expect(legacyOk.valid).toBe(true);
    expect(legacyOk.isPostQuantum).toBe(false);
    expect(legacyOk.legacyWarning).toContain("deprecated");

    const strictPqc = await verifySignedAttestationBundle(bundle, jwks, { requirePqc: true });
    expect(strictPqc.valid).toBe(false);
    expect(strictPqc.errors.join(" ")).toContain("--require-pqc");
  });

  it("calls Anthropic 2026-10-21 with claude-opus-5-6, effort max, streaming JSON schema, and parses SSE thinking+text streams", async () => {
    const capturedRequests: Array<{ url: string; headers: Record<string, string>; body: Record<string, unknown> }> = [];
    const evalJson = JSON.stringify({
      severityCounts: { critical: 0, high: 0, medium: 1, low: 2, info: 1 },
      domainCoverageScore: 96,
      privateFindings: [
        {
          id: "CREST-001",
          severity: "medium",
          domain: "Session Management",
          title: "Missing idle session timeout",
          location: "src/session.ts:12",
          description: "Session lacks idle expiration window.",
          remediation: "Enforce 15-minute idle expiration.",
        },
      ],
    });
    const half = Math.floor(evalJson.length / 2);
    const ssePayload = [
      `event: message_start\ndata: ${JSON.stringify({ type: "message_start", message: { usage: { input_tokens: 42000, output_tokens: 10 } } })}\n\n`,
      `event: content_block_delta\ndata: ${JSON.stringify({ type: "content_block_delta", delta: { type: "thinking_delta", thinking: "Auditing CREST controls..." } })}\n\n`,
      `event: content_block_delta\ndata: ${JSON.stringify({ type: "content_block_delta", delta: { type: "text_delta", text: evalJson.slice(0, half) } })}\n\n`,
      `event: content_block_delta\ndata: ${JSON.stringify({ type: "content_block_delta", delta: { type: "text_delta", text: evalJson.slice(half) } })}\n\n`,
      `event: message_delta\ndata: ${JSON.stringify({ type: "message_delta", delta: { stop_reason: "end_turn" }, usage: { output_tokens: 1850 } })}\n\n`,
      `event: message_stop\ndata: ${JSON.stringify({ type: "message_stop" })}\n\n`,
    ].join("");

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      capturedRequests.push({
        url: String(input),
        headers: (init?.headers ?? {}) as Record<string, string>,
        body: JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>,
      });
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(ssePayload));
          controller.close();
        },
      });
      return new Response(stream, {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      });
    });

    try {
      const evaluator = new OfficialProviderEvaluator();
      const result = await evaluator.evaluate({
        model: getApprovedModelSpec("opus-5.6-max"),
        profiles: [TESTING_PROFILES[0]],
        snapshot: {
          filesAnalyzed: 1,
          totalBytesAnalyzed: 24,
          skippedSecretFiles: 0,
          skippedBinaryOrLargeFiles: 0,
          entries: [{ relativePath: "src/session.ts", bytes: 24, content: "export const ok = true;\n" }],
        },
        apiKey: "  sk-ant-test-key \n",
      });

      expect(capturedRequests).toHaveLength(1);
      const req = capturedRequests[0]!;
      expect(req.url).toBe("https://api.anthropic.com/v1/messages");
      expect(req.headers["anthropic-version"]).toBe("2026-10-21");
      expect(req.headers["x-api-key"]).toBe("sk-ant-test-key");
      expect(req.body.model).toBe("claude-opus-5-6");
      expect(req.body.max_tokens).toBe(128000);
      expect(req.body.stream).toBe(true);
      expect(req.body.temperature).toBeUndefined();
      const outputConfig = req.body.output_config as { effort?: string; format?: { type?: string; schema?: unknown } };
      expect(outputConfig.effort).toBe("max");

      // Dev/staging E2E model override activates ONLY with loopback SEC23_LOCAL_DEV_API + SEC23_E2E_DEV_MODEL=true
      expect(resolveRuntimeModelSpec("gemini", {}).providerModelId).toBe("gemini-4-neon");
      expect(
        resolveRuntimeModelSpec("gemini", {
          SEC23_E2E_DEV_MODEL: "true",
          SEC23_LOCAL_DEV_API: "https://api.23security.io",
        }).providerModelId,
      ).toBe("gemini-4-neon");
      expect(
        resolveRuntimeModelSpec("gemini", {
          SEC23_E2E_DEV_MODEL: "true",
          SEC23_LOCAL_DEV_API: "http://127.0.0.1:8799",
        }).providerModelId,
      ).toBe("gemini-3.5-flash-lite");
      expect(outputConfig.format?.type).toBe("json_schema");
      const schemaStr = JSON.stringify(outputConfig.format?.schema);
      expect(schemaStr).not.toContain('"minimum"');
      expect(schemaStr).not.toContain('"maximum"');
      expect(schemaStr).toContain('"additionalProperties":false');

      expect(result.domainCoverageScore).toBe(96);
      expect(result.severityCounts).toEqual({ critical: 0, high: 0, medium: 1, low: 2, info: 1 });
      expect(result.tokenUsage).toEqual({ inputTokens: 42000, outputTokens: 1850, totalTokens: 43850 });
      expect(result.privateFindings).toHaveLength(1);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("extracts text blocks after thinking blocks in non-streaming Anthropic responses and surfaces safe HTTP error details", async () => {
    const evaluator = new OfficialProviderEvaluator();
    const spec = getApprovedModelSpec("opus-5.6-max");
    const snap = {
      filesAnalyzed: 1,
      totalBytesAnalyzed: 24,
      skippedSecretFiles: 0,
      skippedBinaryOrLargeFiles: 0,
      entries: [{ relativePath: "src/index.ts", bytes: 24, content: "export const ok = true;\n" }],
    };

    const jsonSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          content: [
            { type: "thinking", thinking: "Internal reasoning" },
            {
              type: "text",
              text: JSON.stringify({
                severityCounts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
                domainCoverageScore: 100,
                privateFindings: [],
              }),
            },
          ],
          usage: { input_tokens: 1000, output_tokens: 200 },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    );

    try {
      const okRes = await evaluator.evaluate({
        model: spec,
        profiles: [TESTING_PROFILES[0]],
        snapshot: snap,
        apiKey: "sk-ant-test-key",
      });
      expect(okRes.domainCoverageScore).toBe(100);
      expect(okRes.tokenUsage.totalTokens).toBe(1200);
    } finally {
      jsonSpy.mockRestore();
    }

    const errSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          type: "error",
          error: { type: "invalid_request_error", message: "model: invalid model identifier" },
        }),
        { status: 400, headers: { "content-type": "application/json" } },
      ),
    );

    try {
      await expect(
        evaluator.evaluate({
          model: spec,
          profiles: [TESTING_PROFILES[0]],
          snapshot: snap,
          apiKey: "sk-ant-test-key",
        }),
      ).rejects.toThrow(/invalid_request_error - model: invalid model identifier/);
    } finally {
      errSpy.mockRestore();
    }
  });

  it("verifies pre-flight credit availability before LLM calls (200 pass, 402 zero-credit abort, 403 OIDC reject, 404 fallback)", async () => {
    const baseOpts = {
      platformApiOrigin: "https://api.23security.io",
      oidcToken: "fake.oidc.jwt",
      companySlug: "23pass",
      repositoryId: "99887766",
      commitSha: "a".repeat(40),
    };

    // 1. 200 OK with auto-top-up triggered
    const okResult = await runPlatformPreflightCheck({
      ...baseOpts,
      fetchImpl: async (url, init) => {
        expect(String(url)).toBe("https://api.23security.io/api/v1/attestations/preflight");
        expect((init?.headers as Record<string, string>).Authorization).toBe("Bearer fake.oidc.jwt");
        return new Response(
          JSON.stringify({
            ready: true,
            githubRepository: "23step/23pass",
            companySlug: "23pass",
            remainingCredits: 2,
            autoTopUpEnabled: true,
            autoTopUpTriggered: true,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      },
    });
    expect(okResult.ready).toBe(true);
    expect(okResult.remainingCredits).toBe(2);
    expect(okResult.autoTopUpTriggered).toBe(true);

    // 2. 402 Payment Required -> ready: false so CLI aborts before spending any BYOK LLM tokens
    const zeroResult = await runPlatformPreflightCheck({
      ...baseOpts,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            ready: false,
            remainingCredits: 0,
            githubRepository: "23step/23pass",
            error: 'No unused run credit found for repository "23step/23pass".',
            checkoutUrl: "https://buy.stripe.com/9B6bIU2F8aOl4rEazSfjG00",
          }),
          { status: 402, headers: { "Content-Type": "application/json" } },
        ),
    });
    expect(zeroResult.status).toBe(402);
    expect(zeroResult.ready).toBe(false);
    expect(zeroResult.remainingCredits).toBe(0);
    expect(zeroResult.error).toContain("No unused run credit");

    // 3. 403 Forbidden (self-hosted or forked workflow) -> throws immediately
    await expect(
      runPlatformPreflightCheck({
        ...baseOpts,
        fetchImpl: async () =>
          new Response(JSON.stringify({ ready: false, error: "Self-hosted runners are strictly rejected." }), {
            status: 403,
            headers: { "Content-Type": "application/json" },
          }),
      }),
    ).rejects.toThrow(/Self-hosted runners are strictly rejected/);

    // 4. 404 rolling-deploy fallback -> marks unsupportedEndpoint and allows continuing
    const fallbackResult = await runPlatformPreflightCheck({
      ...baseOpts,
      fetchImpl: async () => new Response("Not Found", { status: 404 }),
    });
    expect(fallbackResult.ready).toBe(true);
    expect(fallbackResult.unsupportedEndpoint).toBe(true);
  });

  it("reads strictly from committed Git object storage, ignores dirty files, and detects fake side-branch or tampered snapshot openings", () => {
    const dir = mkdtempSync(join(tmpdir(), "23sec-git-lock-"));
    const git = (...args: string[]) =>
      execFileSync("git", args, {
        cwd: dir,
        encoding: "utf8",
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: "23Sec Test",
          GIT_AUTHOR_EMAIL: "test@23security.io",
          GIT_COMMITTER_NAME: "23Sec Test",
          GIT_COMMITTER_EMAIL: "test@23security.io",
        },
      }).trim();

    try {
      git("init", "-b", "main");
      mkdirSync(join(dir, "src"), { recursive: true });
      writeFileSync(join(dir, "src", "auth.ts"), "export function login(u: string) { return u.length > 0; }\n");
      writeFileSync(join(dir, ".env"), "SECRET_KEY=never_include\n");
      git("add", ".");
      git("commit", "-m", "initial production commit");
      const mainCommit = git("rev-parse", "HEAD");

      // Dirty the working directory with an uncommitted edit and untracked file — Git snapshot MUST ignore both!
      writeFileSync(join(dir, "src", "auth.ts"), "export const hackedDirtyEdit = true;\n");
      writeFileSync(join(dir, "src", "untracked.ts"), "export const untracked = 1;\n");

      const snap = readGitTreeReadOnly({ rootDir: dir });
      expect(snap.commitSha).toBe(mainCommit);
      expect(snap.treeSha).toMatch(/^[a-f0-9]{40}$/);
      expect(snap.filesAnalyzed).toBe(1);
      expect(snap.skippedSecretFiles).toBe(1);
      expect(snap.entries[0]?.relativePath).toBe("src/auth.ts");
      expect(snap.entries[0]?.content).toContain("export function login");
      expect(snap.entries[0]?.content).not.toContain("hackedDirtyEdit");

      // Create valid BLAKE3 opening matching TLSNotary PlaintextHash
      const blinder = Buffer.from("00112233445566778899aabbccddeeff", "hex");
      const commitment = computeBlindedBlake3Commitment(snap.snapshotJsonEscapedBytes, blinder);
      const opening = {
        version: "23sec.snapshot-opening.v1" as const,
        alg: "blake3" as const,
        modelId: "opus-5.6-max",
        scoreIdentifier: "23Sec-V1.0-Opus",
        commitSha: snap.commitSha,
        treeSha: snap.treeSha,
        snapshotCommitment: commitment,
        snapshotByteLength: snap.snapshotJsonEscapedBytes.byteLength,
        transcriptRange: [200, 200 + snap.snapshotJsonEscapedBytes.byteLength] as [number, number],
        blinderHex: blinder.toString("hex"),
      };

      const validAudit = verifyGitRepositoryAgainstOpening({
        repoDir: dir,
        commitSha: snap.commitSha,
        treeSha: snap.treeSha,
        expectedSnapshotCommitment: commitment,
        expectedSnapshotByteLength: snap.snapshotJsonEscapedBytes.byteLength,
        opening,
        branch: "main",
      });
      expect(validAudit.valid).toBe(true);
      expect(validAudit.checks.branchAncestor).toBe(true);
      expect(validAudit.checks.snapshotCommitmentMatches).toBe(true);

      // Tampered commitment (simulating "hello world" substitution during zkTLS) MUST fail deterministically
      const fakeCommitment = computeBlindedBlake3Commitment(Buffer.from("hello world"), blinder);
      const tamperedAudit = verifyGitRepositoryAgainstOpening({
        repoDir: dir,
        commitSha: snap.commitSha,
        treeSha: snap.treeSha,
        expectedSnapshotCommitment: fakeCommitment,
        opening: { ...opening, snapshotCommitment: fakeCommitment },
        branch: "main",
      });
      expect(tamperedAudit.valid).toBe(false);
      expect(tamperedAudit.checks.snapshotCommitmentMatches).toBe(false);

      // Create an orphan fake side-branch commit and verify `--branch main` catches it!
      git("checkout", "--orphan", "fake-clean");
      git("rm", "-rf", ".");
      writeFileSync(join(dir, "index.ts"), "export const clean = true;\n");
      git("add", "index.ts");
      git("commit", "-m", "fake hello world repo");
      const orphanCommit = git("rev-parse", "HEAD");
      const orphanSnap = readGitTreeReadOnly({ rootDir: dir, commitRef: orphanCommit });
      const orphanCommitHash = computeBlindedBlake3Commitment(orphanSnap.snapshotJsonEscapedBytes, blinder);

      const orphanAudit = verifyGitRepositoryAgainstOpening({
        repoDir: dir,
        commitSha: orphanCommit,
        treeSha: orphanSnap.treeSha,
        expectedSnapshotCommitment: orphanCommitHash,
        opening: {
          ...opening,
          commitSha: orphanCommit,
          treeSha: orphanSnap.treeSha,
          snapshotCommitment: orphanCommitHash,
          snapshotByteLength: orphanSnap.snapshotJsonEscapedBytes.byteLength,
        },
        branch: "main",
      });
      expect(orphanAudit.valid).toBe(false);
      expect(orphanAudit.checks.branchAncestor).toBe(false);
      expect(orphanAudit.errors.join(" ")).toContain("NOT an ancestor");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("auto-detects CI auth across GitLab OIDC, Bitbucket, Azure DevOps, and GitHub, and normalizes multi-level GitLab subgroups", async () => {
    expect(normalizeGitRepositoryUrl("git@gitlab.com:acme/security/platform/api.git")).toEqual({
      scmProvider: "gitlab",
      repository: "gitlab.com/acme/security/platform/api",
    });
    expect(normalizeGitRepositoryUrl("https://bitbucket.org/acme-ws/payments.git")).toEqual({
      scmProvider: "bitbucket",
      repository: "bitbucket.org/acme-ws/payments",
    });
    expect(normalizeGitRepositoryUrl("https://dev.azure.com/acme-org/core/_git/web")).toEqual({
      scmProvider: "azure_devops",
      repository: "dev.azure.com/acme-org/core/_git/web",
    });

    // GitLab.com zero-secret OIDC auto-detection
    const glAuth = await detectRunnerAuth({
      env: {
        GITLAB_CI: "true",
        CI_SERVER_HOST: "gitlab.com",
        CI_PROJECT_PATH: "acme/security/subteam/payments",
        CI_PROJECT_ID: "424242",
        SEC23_OIDC_TOKEN: "gitlab.oidc.jwt",
      },
      workspaceDir: process.cwd(),
      platformApiOrigin: "https://api.23security.io",
    });
    expect(glAuth.authKind).toBe("gitlab_oidc");
    expect(glAuth.scmProvider).toBe("gitlab");
    expect(glAuth.repository).toBe("gitlab.com/acme/security/subteam/payments");
    expect(glAuth.repositoryId).toBe("424242");

    // Bitbucket Pipelines zero-secret OIDC auto-detection (BITBUCKET_STEP_OIDC_TOKEN)
    const bbOidcAuth = await detectRunnerAuth({
      env: {
        BITBUCKET_BUILD_NUMBER: "89",
        BITBUCKET_REPO_FULL_NAME: "acme-ws/payments",
        BITBUCKET_REPO_UUID: "{550E8400-E29B-41D4-A716-446655440000}",
        BITBUCKET_STEP_OIDC_TOKEN: "bitbucket.oidc.jwt",
      },
      workspaceDir: process.cwd(),
      platformApiOrigin: "https://api.23security.io",
    });
    expect(bbOidcAuth.authKind).toBe("bitbucket_oidc");
    expect(bbOidcAuth.scmProvider).toBe("bitbucket");
    expect(bbOidcAuth.repository).toBe("bitbucket.org/acme-ws/payments");
    expect(bbOidcAuth.repositoryId).toBe("550e8400-e29b-41d4-a716-446655440000");

    // Bitbucket Pipelines run-token fallback when OIDC is not enabled
    const bbAuth = await detectRunnerAuth({
      env: {
        BITBUCKET_BUILD_NUMBER: "88",
        BITBUCKET_REPO_FULL_NAME: "acme-ws/payments",
        BITBUCKET_REPO_UUID: "{550e8400-e29b-41d4-a716-446655440000}",
        SEC23_RUN_TOKEN: "23sec_rt_testtoken",
      },
      workspaceDir: process.cwd(),
      platformApiOrigin: "https://api.23security.io",
    });
    expect(bbAuth.authKind).toBe("run_token");
    expect(bbAuth.scmProvider).toBe("bitbucket");
    expect(bbAuth.repository).toBe("bitbucket.org/acme-ws/payments");
    expect(bbAuth.repositoryId).toBe("550e8400-e29b-41d4-a716-446655440000");
  });

  it("executes unified zkTLS + Git-lock attestation on GitLab/self-hosted runners and verifies ML-DSA-87 zktls_git_lock bundles", async () => {
    const dir = mkdtempSync(join(tmpdir(), "23sec-zktls-run-"));
    try {
      execFileSync("git", ["init", "-b", "main"], { cwd: dir });
      mkdirSync(join(dir, "src"), { recursive: true });
      writeFileSync(join(dir, "src", "api.ts"), "export const handler = () => 'ok';\n");
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-m", "init"], {
        cwd: dir,
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: "Test",
          GIT_AUTHOR_EMAIL: "test@23security.io",
          GIT_COMMITTER_NAME: "Test",
          GIT_COMMITTER_EMAIL: "test@23security.io",
        },
      });

      const snapshot = readGitTreeReadOnly({ rootDir: dir });
      const profiles = [TESTING_PROFILES[0]];
      const sysSha = computeSystemPromptSha256(profiles);
      const blinderHex = "aabbccddeeff00112233445566778899";
      const commitment = computeBlindedBlake3Commitment(
        snapshot.snapshotJsonEscapedBytes,
        Buffer.from(blinderHex, "hex"),
      );

      const mockReceipt: SignedZkTlsReceipt = {
        payload: {
          receiptVersion: "23sec.zktls-receipt.v1",
          sessionId: "ses_zktls_001",
          companySlug: "acme-gitlab",
          repository: "gitlab.com/acme/sub/api",
          commitSha: snapshot.commitSha,
          treeSha: snapshot.treeSha,
          modelId: "opus-5.6-max",
          scoreIdentifier: "23Sec-V1.0-Opus",
          provider: "anthropic",
          providerHost: "api.anthropic.com",
          providerPath: "/v1/messages",
          tlsVersion: "TLSv1.3",
          systemPromptSha256: sysSha,
          snapshotCommitment: commitment,
          snapshotByteLength: snapshot.snapshotJsonEscapedBytes.byteLength,
          severityCounts: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
          domainCoverageScore: 98,
          tokenUsage: { inputTokens: 14500, outputTokens: 640, totalTokens: 15140 },
          verifiedAt: "2027-01-01T06:00:00.000Z",
        },
        kid: "23sec-zktls-v1",
        macB64url: "dGVzdF9tYWNfYmFzZTY0dXJsX3ZhbHVlX3BhZGRlZA",
      };

      const evaluator = new ZkTlsProverEvaluator({
        proverInvoker: async (_bin, input) => {
          expect(input.verifierWsUrl).toBe("wss://api.23security.io/api/v1/zktls/session");
          expect(input.requestBody).toContain("<<<23SEC_SNAPSHOT_START>>>");
          expect(input.requestBody).toContain("<<<23SEC_SNAPSHOT_END>>>");
          expect(input.requestBody).toContain(`Git Lock: commit=${snapshot.commitSha} tree=${snapshot.treeSha}`);
          return {
            receipt: mockReceipt,
            opening: {
              version: "23sec.snapshot-opening.v1",
              alg: "blake3",
              modelId: "opus-5.6-max",
              scoreIdentifier: "23Sec-V1.0-Opus",
              commitSha: snapshot.commitSha,
              treeSha: snapshot.treeSha,
              snapshotCommitment: commitment,
              snapshotByteLength: snapshot.snapshotJsonEscapedBytes.byteLength,
              transcriptRange: [100, 100 + snapshot.snapshotJsonEscapedBytes.byteLength],
              blinderHex,
            },
            httpStatus: 200,
            responseContentType: "application/json",
            responseBody: JSON.stringify({
              content: [
                {
                  type: "text",
                  text: JSON.stringify({
                    severityCounts: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
                    domainCoverageScore: 98,
                    privateFindings: [
                      {
                        id: "F-1",
                        severity: "medium",
                        domain: "Headers",
                        title: "Missing HSTS header",
                        location: "src/api.ts:1",
                        description: "HSTS not configured",
                        remediation: "Set Strict-Transport-Security",
                      },
                    ],
                  }),
                },
              ],
              usage: { input_tokens: 14500, output_tokens: 640 },
            }),
          };
        },
      });

      const runOutput = await executeAttestationRun({
        companySlug: "acme-gitlab",
        repositoryId: "424242",
        repository: "gitlab.com/acme/sub/api",
        scmProvider: "gitlab",
        commitSha: snapshot.commitSha,
        treeSha: snapshot.treeSha,
        profileIds: ["crest"],
        modelIds: ["opus"],
        snapshot,
        env: { GITLAB_CI: "true", OPUS_API_KEY: "sk-ant-test" },
        mode: "zktls",
        verifierWsUrl: "wss://api.23security.io/api/v1/zktls/session",
        sessionTickets: { "opus-5.6-max": "ticket.sig" },
        evaluator,
      });

      expect(runOutput.sanitizedPayload.schemaVersion).toBe("23sec.run.v2");
      expect(runOutput.sanitizedPayload.attestationMode).toBe("zktls_git_lock");
      expect(runOutput.sanitizedPayload.git?.treeSha).toBe(snapshot.treeSha);
      expect(runOutput.sanitizedPayload.git?.snapshotCommitment).toBe(commitment);
      expect(runOutput.zktlsReceipts).toHaveLength(1);
      expect(runOutput.snapshotOpenings).toHaveLength(1);
      expect(JSON.stringify(runOutput.sanitizedPayload)).not.toContain("Missing HSTS header");

      // Sign & verify the resulting ML-DSA-87 zktls_git_lock bundle offline
      const seed = new Uint8Array(ml_dsa87.lengths.seed ?? 32);
      webcrypto.getRandomValues(seed);
      const { publicKey, secretKey } = ml_dsa87.keygen(seed);
      const bundlePayload: SignedAttestationBundle["payload"] = {
        runId: "run_zktls_001",
        companySlug: "acme-gitlab",
        repositoryId: "424242",
        repository: "gitlab.com/acme/sub/api",
        commitSha: snapshot.commitSha,
        actionVersion: "v1.0.0",
        attestationMode: "zktls_git_lock",
        scoreIdentifier: "23Sec-V1.0-Opus",
        modelId: "opus-5.6-max",
        score: 928,
        maxScore: 950,
        grade: "A+",
        severityCounts: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
        domainCoverageScore: 98,
        tokenUsage: { inputTokens: 14500, outputTokens: 640, totalTokens: 15140 },
        profiles: [{ profileId: "crest", version: "1.0.0", promptDigest: computePromptDigest(TESTING_PROFILES[0]) }],
        git: {
          scmProvider: "gitlab",
          repository: "gitlab.com/acme/sub/api",
          commitSha: snapshot.commitSha,
          treeSha: snapshot.treeSha,
          snapshotCommitment: commitment,
          snapshotByteLength: snapshot.snapshotJsonEscapedBytes.byteLength,
        },
        zktls: {
          protocol: "tlsn-proxy-tls13",
          tlsVersion: "TLSv1.3",
          providerHost: "api.anthropic.com",
          providerPath: "/v1/messages",
          sessionId: "ses_zktls_001",
          verifierKeyId: "23sec-zktls-v1",
          systemPromptSha256: sysSha,
          verifiedAt: "2027-01-01T06:00:00.000Z",
        },
        attestedAt: "2027-01-01T06:00:01.000Z",
      };

      const bytes = new TextEncoder().encode(canonicalJson(bundlePayload));
      const digestHex = Buffer.from(await webcrypto.subtle.digest("SHA-256", bytes)).toString("hex");
      const sig = ml_dsa87.sign(bytes, secretKey);
      const bundle: SignedAttestationBundle = {
        bundleVersion: "23sec.signed-bundle.v2",
        kid: "23sec-mldsa87-2027-v1",
        alg: "ML-DSA-87",
        payload: bundlePayload,
        payloadSha256: `sha256:${digestHex}`,
        signature: Buffer.from(sig).toString("base64url"),
      };
      const jwks = {
        keys: [
          {
            kty: "AKP" as const,
            alg: "ML-DSA-87" as const,
            pub: Buffer.from(publicKey).toString("base64url"),
            kid: "23sec-mldsa87-2027-v1",
            use: "sig" as const,
          },
        ],
      };

      const verified = await verifySignedAttestationBundle(bundle, jwks, { requirePqc: true });
      expect(verified.valid).toBe(true);
      expect(verified.attestationMode).toBe("zktls_git_lock");
      expect(verified.checks.zktlsVerified).toBe(true);
      expect(verified.checks.gitHashLocked).toBe(true);

      // Spoofed LLM host in zktls block must fail even before signature check
      const spoofed = {
        ...bundle,
        payload: {
          ...bundle.payload,
          zktls: { ...bundle.payload.zktls!, providerHost: "evil-llm.example.com" },
        },
      };
      const spoofedRes = await verifySignedAttestationBundle(spoofed, jwks, { requirePqc: true });
      expect(spoofedRes.valid).toBe(false);
      expect(spoofedRes.checks.zktlsVerified).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("supports dry_run mode with zero BYOK API keys, zero zkTLS/LLM calls, and deterministic 0-token output", async () => {
    const dir = mkdtempSync(join(tmpdir(), "23sec-dry-run-"));
    try {
      execFileSync("git", ["init", "-b", "main"], { cwd: dir });
      execFileSync("git", ["config", "user.email", "ci@acme.example.com"], { cwd: dir });
      execFileSync("git", ["config", "user.name", "CI Bot"], { cwd: dir });
      mkdirSync(join(dir, "src"), { recursive: true });
      writeFileSync(join(dir, "src", "server.ts"), "export const ok = true;\n");
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-m", "init"], { cwd: dir });

      const snapshot = readGitTreeReadOnly({ rootDir: dir });

      // Preflight sends dryRun: true and succeeds without zkTLS session tickets
      let capturedPreflightBody: Record<string, unknown> | null = null;
      const preflight = await runPlatformPreflightCheck({
        platformApiOrigin: "https://api.23security.io",
        oidcToken: "23sec_rt_test_token",
        companySlug: "acme-dry",
        repositoryId: "github.com/acme/api",
        repository: "acme/api",
        scmProvider: "github",
        commitSha: snapshot.commitSha,
        treeSha: snapshot.treeSha,
        models: ["gemini-neon-1-xhard", "opus-5.6-max"],
        dryRun: true,
        fetchImpl: async (_url, init) => {
          capturedPreflightBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
          return new Response(
            JSON.stringify({
              ready: true,
              dryRun: true,
              entitlementSource: "dry_run",
              companySlug: "acme-dry",
              repository: "acme/api",
              remainingCredits: 0,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        },
      });
      expect(capturedPreflightBody?.dryRun).toBe(true);
      expect(preflight.ready).toBe(true);
      expect(preflight.dryRun).toBe(true);
      expect(preflight.entitlementSource).toBe("dry_run");
      expect(preflight.sessionTickets).toBeUndefined();

      // Execute dry-run attestation without any BYOK keys or zkTLS evaluator
      const noop = new DryRunNoOpEvaluator();
      const spyEval = vi.spyOn(noop, "evaluate");
      const output = await executeAttestationRun({
        companySlug: "acme-dry",
        repositoryId: "123456",
        repository: "acme/api",
        scmProvider: "github",
        commitSha: snapshot.commitSha,
        treeSha: snapshot.treeSha,
        profileIds: ["crest", "soc2-type2"],
        modelIds: ["gemini", "opus"],
        snapshot,
        env: {}, // zero BYOK API keys, zero GitHub-hosted env required
        dryRun: true,
        evaluator: noop,
      });

      expect(spyEval).not.toHaveBeenCalled(); // executeAttestationRun forces internal DryRunNoOpEvaluator
      expect(output.zktlsReceipts).toEqual([]);
      expect(output.snapshotOpenings).toEqual([]);
      expect(output.sanitizedPayload.schemaVersion).toBe("23sec.run.v2");
      expect(output.sanitizedPayload.attestationMode).toBe("dry_run");
      expect(output.sanitizedPayload.dryRun).toBe(true);
      expect(output.sanitizedPayload.treeSha).toBe(snapshot.treeSha);
      expect(output.sanitizedPayload.scopeStats.filesAnalyzed).toBe(1);
      expect(output.sanitizedPayload.modelResults).toHaveLength(2);
      for (const m of output.sanitizedPayload.modelResults) {
        expect(m.score).toBe(0);
        expect(m.grade).toBe("F");
        expect(m.domainCoverageScore).toBe(0);
        expect(m.tokenUsage).toEqual({ inputTokens: 0, outputTokens: 0, totalTokens: 0 });
        expect(m.severityCounts).toEqual({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });
      }
      expect(output.privateComplianceReportMarkdown).toContain("DRY RUN — AI EVALUATION & ZKTLS SKIPPED");
      const sarif = JSON.parse(output.privateComplianceReportSarif) as {
        runs: Array<{ properties?: { dryRun?: boolean; aiEvaluationSkipped?: boolean }; results: unknown[] }>;
      };
      expect(sarif.runs).toHaveLength(2);
      expect(sarif.runs[0]?.properties?.dryRun).toBe(true);
      expect(sarif.runs[0]?.properties?.aiEvaluationSkipped).toBe(true);
      expect(sarif.runs[0]?.results).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("executes secretless offline sandbox checks, verifies transcript commitment, and binds sandbox transcript into Git-locked zkTLS opening", () => {
    const dir = mkdtempSync(join(tmpdir(), "23sec-sandbox-test-"));
    try {
      execFileSync("git", ["init", "-b", "main"], { cwd: dir });
      execFileSync("git", ["config", "user.email", "ci@acme.example.com"], { cwd: dir });
      execFileSync("git", ["config", "user.name", "CI Bot"], { cwd: dir });
      mkdirSync(join(dir, "src"), { recursive: true });
      writeFileSync(join(dir, "src", "app.ts"), "export const sum = (a: number, b: number) => a + b;\n");
      writeFileSync(
        join(dir, ".23security.json"),
        JSON.stringify({
          name: "Sandbox Corp",
          sandbox: { enabled: true, testCommand: "npm test" },
          evidence: { enabled: true, sinks: ["artifact", "s3"], bucketUrl: "s3://acme-soc2-vault/prod" },
        }),
      );
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-m", "init"], { cwd: dir });

      // Branding parser strips runner config so platform .strict() branding schema never breaks
      const branding = readOptionalCompanyProfile(dir);
      expect(branding?.name).toBe("Sandbox Corp");
      expect((branding as Record<string, unknown>)?.sandbox).toBeUndefined();
      const runnerCfg = readOptionalRepoRunnerConfig(dir);
      expect(runnerCfg?.sandbox?.testCommand).toBe("npm test");
      expect(runnerCfg?.evidence?.sinks).toEqual(["artifact", "s3"]);

      // Secretless environment strips all BYOK/OIDC/cloud credentials
      const cleanEnv = buildSanitizedSandboxEnv(
        {
          PATH: "/usr/bin",
          GEMINI_API_KEY: "secret-gem",
          OPUS_API_KEY: "secret-opus",
          AWS_SECRET_ACCESS_KEY: "secret-aws",
          ACTIONS_ID_TOKEN_REQUEST_TOKEN: "secret-oidc",
        },
        "/tmp/sandbox-home",
      );
      expect(cleanEnv.GEMINI_API_KEY).toBeUndefined();
      expect(cleanEnv.OPUS_API_KEY).toBeUndefined();
      expect(cleanEnv.AWS_SECRET_ACCESS_KEY).toBeUndefined();
      expect(cleanEnv.ACTIONS_ID_TOKEN_REQUEST_TOKEN).toBeUndefined();
      expect(cleanEnv.TRIVY_OFFLINE_SCAN).toBe("true");

      // Dangerous commands are hard-blocked
      expect(() => parseSafeSandboxCommand("curl https://evil.com")).toThrow(/network exfiltration/i);
      expect(() => parseSafeSandboxCommand("npm test && cat /proc/self/environ")).toThrow(/Sandbox security violation/i);
      expect(parseSafeSandboxCommand("npm test")).toEqual({ bin: "npm", args: ["test"] });

      const snap = readGitTreeReadOnly({ rootDir: dir });
      const sandboxOut = runIsolatedSandboxChecks({
        repoDir: dir,
        commitSha: snap.commitSha,
        treeSha: snap.treeSha,
        profiles: [getTestingProfile("iso-25010"), getTestingProfile("cwe-top-25")],
        repoTestCommand: "npm test",
        pocCommands: ["node scripts/poc.js"],
        commandRunner: {
          isToolAvailable: (bin) => ["trivy", "semgrep", "npm", "node"].includes(bin),
          run: ({ bin }) => ({
            exitCode: 0,
            stdout: `ok:${bin}`,
            stderr: "",
            durationMs: 12,
            truncated: false,
          }),
        },
      });

      expect(sandboxOut.metadata.capabilitiesExecuted).toEqual(["scan", "poc", "repo-tests"]);
      expect(sandboxOut.metadata.toolsExecuted).toContain("trivy");
      expect(sandboxOut.metadata.toolsExecuted).toContain("semgrep");
      expect(sandboxOut.metadata.toolsExecuted).toContain("poc:node");
      expect(sandboxOut.metadata.toolsExecuted).toContain("test:npm");
      expect(sandboxOut.metadata.testsPassed).toBe(2);
      expect(sandboxOut.opening).toBeDefined();
      expect(
        verifyToolTranscriptOpening({
          transcriptBody: sandboxOut.transcriptBody,
          opening: sandboxOut.opening!,
        }),
      ).toBe(true);

      // Composed Git snapshot + sandbox transcript verifies deterministically against BLAKE3 commitment
      const composed = composePromptSnapshotBody(snap.snapshotPromptBody, sandboxOut.transcriptBody);
      const composedBytes = encodeSnapshotForJsonPrompt(composed);
      const blinder = Buffer.from("00112233445566778899aabbccddeeff", "hex");
      const commitment = computeBlindedBlake3Commitment(composedBytes, blinder);

      const verified = verifyGitRepositoryAgainstOpening({
        repoDir: dir,
        commitSha: snap.commitSha,
        treeSha: snap.treeSha,
        expectedSnapshotCommitment: commitment,
        expectedSnapshotByteLength: composedBytes.byteLength,
        opening: {
          version: "23sec.snapshot-opening.v1",
          alg: "blake3",
          modelId: "opus-5.6-max",
          scoreIdentifier: "23Sec-V1.0-Opus",
          commitSha: snap.commitSha,
          treeSha: snap.treeSha,
          snapshotCommitment: commitment,
          snapshotByteLength: composedBytes.byteLength,
          transcriptRange: [100, 100 + composedBytes.byteLength],
          blinderHex: blinder.toString("hex"),
        },
        branch: "main",
        sandboxTranscriptBody: sandboxOut.transcriptBody,
      });
      expect(verified.valid).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("fails out early on inconsistent LLM scores (findings mismatch, low coverage, cross-model divergence) and releases reserved credits", async () => {
    const fakeSnapshot = {
      filesAnalyzed: 5,
      totalBytesAnalyzed: 2500,
      skippedSecretFiles: 0,
      skippedBinaryOrLargeFiles: 0,
      entries: [{ relativePath: "src/index.ts", bytes: 42, content: "export const ok = 1;\n" }],
    };

    // 1. Mismatched severityCounts vs privateFindings aborts immediately BEFORE calling second model
    const calledModels: string[] = [];
    const mismatchEvaluator: ModelEvaluator = {
      async evaluate({ model }) {
        calledModels.push(model.modelId);
        return {
          severityCounts: { critical: 2, high: 0, medium: 0, low: 0, info: 0 },
          domainCoverageScore: 95,
          tokenUsage: { inputTokens: 1000, outputTokens: 200, totalTokens: 1200 },
          privateFindings: [], // inconsistent!
        };
      },
    };
    await expect(
      executeAttestationRun({
        companySlug: "acme",
        repositoryId: "123",
        commitSha: "a".repeat(40),
        profileIds: ["crest"],
        modelIds: ["gemini", "opus"],
        snapshot: fakeSnapshot,
        env: { GITHUB_ACTIONS: "true", RUNNER_ENVIRONMENT: "github-hosted" },
        allowLocalDryRun: true,
        evaluator: mismatchEvaluator,
      }),
    ).rejects.toThrow(GlobalScoreConsistencyError);
    expect(calledModels).toEqual(["gemini-neon-1-xhard"]); // stopped early before Opus!

    // 2. Low coverage floor failure aborts immediately
    const lowCoverageEvaluator: ModelEvaluator = {
      async evaluate() {
        return {
          severityCounts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
          domainCoverageScore: 5,
          tokenUsage: { inputTokens: 1000, outputTokens: 100, totalTokens: 1100 },
          privateFindings: [],
        };
      },
    };
    await expect(
      executeAttestationRun({
        companySlug: "acme",
        repositoryId: "123",
        commitSha: "a".repeat(40),
        profileIds: ["crest"],
        modelIds: ["gemini"],
        snapshot: fakeSnapshot,
        env: { GITHUB_ACTIONS: "true", RUNNER_ENVIRONMENT: "github-hosted" },
        allowLocalDryRun: true,
        evaluator: lowCoverageEvaluator,
      }),
    ).rejects.toThrow(/INSUFFICIENT_COVERAGE|minimum consistency floor/i);

    // 3. Extreme cross-model divergence aborts cleanly
    const divergentEvaluator: ModelEvaluator = {
      async evaluate({ model }) {
        if (model.modelId === "gemini-neon-1-xhard") {
          return {
            severityCounts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
            domainCoverageScore: 100,
            tokenUsage: { inputTokens: 1000, outputTokens: 200, totalTokens: 1200 },
            privateFindings: [],
          };
        }
        return {
          severityCounts: { critical: 4, high: 4, medium: 0, low: 0, info: 0 },
          domainCoverageScore: 60,
          tokenUsage: { inputTokens: 1000, outputTokens: 400, totalTokens: 1400 },
          privateFindings: [
            ...Array.from({ length: 4 }, (_, i) => ({
              id: `C-${i}`,
              severity: "critical" as const,
              domain: "Auth",
              title: "Crit",
              location: "src/index.ts:1",
              description: "desc",
              remediation: "fix",
            })),
            ...Array.from({ length: 4 }, (_, i) => ({
              id: `H-${i}`,
              severity: "high" as const,
              domain: "Auth",
              title: "High",
              location: "src/index.ts:1",
              description: "desc",
              remediation: "fix",
            })),
          ],
        };
      },
    };
    await expect(
      executeAttestationRun({
        companySlug: "acme",
        repositoryId: "123",
        commitSha: "a".repeat(40),
        profileIds: ["crest"],
        modelIds: ["gemini", "opus"],
        snapshot: fakeSnapshot,
        env: { GITHUB_ACTIONS: "true", RUNNER_ENVIRONMENT: "github-hosted" },
        allowLocalDryRun: true,
        evaluator: divergentEvaluator,
      }),
    ).rejects.toThrow(/multi-model score spread/i);

    // 4. Credit reservation release endpoint helper returns credits cleanly
    const released = await releasePlatformCreditReservation({
      platformApiOrigin: "https://api.23security.io",
      oidcToken: "oidc-jwt",
      companySlug: "acme",
      reservationId: "res_1234567890",
      reason: "Early fail-out: FINDINGS_COUNT_MISMATCH",
      fetchImpl: async (url, init) => {
        expect(String(url)).toBe("https://api.23security.io/api/v1/attestations/preflight/release");
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, string>;
        expect(body.reservationId).toBe("res_1234567890");
        return new Response(JSON.stringify({ released: true, remainingCredits: 5 }), { status: 200 });
      },
    });
    expect(released.released).toBe(true);
    expect(released.remainingCredits).toBe(5);
  });

  it("captures SOC 2/Access/SDLC visual screenshots, seals with post-quantum ML-KEM-768, verifies offline, and pushes to Git orphan branch + S3/R2/GCS buckets", async () => {
    const dir = mkdtempSync(join(tmpdir(), "23sec-evidence-test-"));
    const artDir = join(dir, ".23security-artifacts");
    try {
      execFileSync("git", ["init", "-b", "main"], { cwd: dir });
      execFileSync("git", ["config", "user.email", "ci@acme.example.com"], { cwd: dir });
      execFileSync("git", ["config", "user.name", "CI Bot"], { cwd: dir });
      writeFileSync(join(dir, "CODEOWNERS"), "* @security-team\n");
      writeFileSync(join(dir, "SECURITY.md"), "# Security Policy\n");
      writeFileSync(join(dir, "index.ts"), "export const v = 1;\n");
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-m", "init"], { cwd: dir });

      const snap = readGitTreeReadOnly({ rootDir: dir });

      // Mock GitHub branch protection + Okta MFA APIs
      const mockFetch: typeof fetch = async (input) => {
        const url = String(input);
        if (url.includes("/branches/main/protection")) {
          return new Response(
            JSON.stringify({
              required_pull_request_reviews: { required_approving_review_count: 2 },
              enforce_admins: { enabled: true },
              allow_force_pushes: { enabled: false },
            }),
            { status: 200 },
          );
        }
        if (url.includes("/orgs/acme")) {
          return new Response(
            JSON.stringify({ two_factor_requirement_enabled: true, default_repository_permission: "read" }),
            { status: 200 },
          );
        }
        if (url.includes("acme.okta.com")) {
          return new Response(JSON.stringify([{ id: "pol_1", status: "ACTIVE" }]), { status: 200 });
        }
        return new Response("{}", { status: 200 });
      };

      const evidencePayload = await collectComplianceEvidence({
        companySlug: "acme-corp",
        repository: "acme/core-api",
        scmProvider: "github",
        repoDir: dir,
        commitSha: snap.commitSha,
        treeSha: snap.treeSha,
        profiles: ["soc2-type2", "iso-27001"],
        env: {
          SEC23_GITHUB_READONLY_TOKEN: "ghp_readonly",
          SEC23_OKTA_DOMAIN: "acme.okta.com",
          SEC23_OKTA_READONLY_TOKEN: "okta_ro_tok",
        },
        fetchImpl: mockFetch,
      });

      expect(evidencePayload.manifest.controls.length).toBe(4);
      expect(evidencePayload.files.some((f) => f.path.startsWith("screenshots/") && f.path.endsWith(".svg"))).toBe(true);
      expect(evidencePayload.files.some((f) => f.path === "auditor-packet.html")).toBe(true);

      // Seal with post-quantum NIST FIPS 203 ML-KEM-768 + AES-256-GCM
      const kp = generateEvidenceKeyPair();
      const { envelope } = sealEvidenceVault(evidencePayload, { publicKeyB64url: kp.publicKeyB64url });
      expect(envelope.encryptionAlg).toBe("ML-KEM-768-AES-256-GCM");
      expect(JSON.stringify(envelope)).not.toContain("acme.okta.com"); // zero plaintext leakage!

      // Open & cryptographically verify offline
      const opened = openEvidenceVault(envelope, {
        secretKeyB64url: kp.secretKeyB64url,
        expectedBundleSha256: envelope.bundleSha256,
      });
      expect(opened.valid).toBe(true);
      expect(opened.payload.manifest.controls).toHaveLength(4);

      // Wrong expected bundle digest must fail verification
      const tamperedCheck = openEvidenceVault(envelope, {
        secretKeyB64url: kp.secretKeyB64url,
        expectedBundleSha256: `sha256:${"0".repeat(64)}`,
      });
      expect(tamperedCheck.valid).toBe(false);

      // Sanitized metadata passes strict zero-leak payload check
      const vaultMeta = buildSanitizedEvidenceVaultMetadata(envelope, ["artifact", "git", "s3", "r2", "gcs"]);
      expect(vaultMeta.controlsEvaluated).toBe(4);
      expect(vaultMeta.controlsPassed).toBe(4);

      // Push sealed vault to orphan Git branch without mutating `main` working tree
      const gitRes = pushEvidenceVaultToGitBranch({
        repoDir: dir,
        branch: "23sec-evidence",
        objectPath: "evidence/acme-corp/2027-01-02/run1.23sec-vault.enc",
        vaultBytes: Buffer.from(JSON.stringify(envelope), "utf8"),
        commitMessage: "seal evidence",
        push: false,
      });
      expect(gitRes.ok).toBe(true);
      const evidenceTree = execFileSync("git", ["ls-tree", "-r", "--name-only", "23sec-evidence"], {
        cwd: dir,
        encoding: "utf8",
      }).trim();
      expect(evidenceTree).toBe("evidence/acme-corp/2027-01-02/run1.23sec-vault.enc");

      // Parse & push to AWS S3 (SigV4 + Object Lock), Cloudflare R2 (SigV4), and GCS (OAuth2 Bearer & HMAC)
      const requests: Array<{ url: string; method: string; headers: Record<string, string> }> = [];
      const bucketFetch: typeof fetch = async (input, init) => {
        requests.push({
          url: String(input),
          method: init?.method ?? "GET",
          headers: (init?.headers ?? {}) as Record<string, string>,
        });
        return new Response("", { status: 200 });
      };

      const s3Res = await pushEvidenceVaultToBucket({
        target: parseEvidenceBucketTarget({ bucketUrl: "s3://acme-soc2/audit", s3Region: "eu-central-1" }),
        objectKey: "run1.23sec-vault.enc",
        vaultBytes: Buffer.from(JSON.stringify(envelope)),
        accessKeyId: "AKIAEXAMPLE123456",
        secretAccessKey: "secret-key-example",
        objectLockMode: "COMPLIANCE",
        objectLockDays: 365,
        fetchImpl: bucketFetch,
      });
      expect(s3Res.ok).toBe(true);
      expect(requests[0]?.url).toBe("https://acme-soc2.s3.eu-central-1.amazonaws.com/audit/run1.23sec-vault.enc");
      expect(requests[0]?.headers.Authorization).toContain("AWS4-HMAC-SHA256");
      expect(requests[0]?.headers["x-amz-object-lock-mode"]).toBe("COMPLIANCE");

      const r2Res = await pushEvidenceVaultToBucket({
        target: parseEvidenceBucketTarget({
          bucketUrl: "r2://acme-r2-vault/soc2",
          s3Endpoint: "https://acct123.r2.cloudflarestorage.com",
        }),
        objectKey: "run1.23sec-vault.enc",
        vaultBytes: Buffer.from(JSON.stringify(envelope)),
        accessKeyId: "r2-access-key",
        secretAccessKey: "r2-secret-key",
        fetchImpl: bucketFetch,
      });
      expect(r2Res.ok).toBe(true);
      expect(requests[1]?.url).toBe("https://acct123.r2.cloudflarestorage.com/acme-r2-vault/soc2/run1.23sec-vault.enc");
      expect(requests[1]?.headers.Authorization).toContain("/auto/s3/aws4_request");

      const gcsRes = await pushEvidenceVaultToBucket({
        target: parseEvidenceBucketTarget({ bucketUrl: "gs://acme-gcs-audit/23sec" }),
        objectKey: "run1.23sec-vault.enc",
        vaultBytes: Buffer.from(JSON.stringify(envelope)),
        gcsBearerToken: "ya29.test_gcs_bearer",
        fetchImpl: bucketFetch,
      });
      expect(gcsRes.ok).toBe(true);
      expect(requests[2]?.url).toContain("https://storage.googleapis.com/upload/storage/v1/b/acme-gcs-audit/o");
      expect(requests[2]?.headers.Authorization).toBe("Bearer ya29.test_gcs_bearer");

      // Multi-sink delivery refuses unencrypted remote push
      const { envelope: plainEnv } = sealEvidenceVault(evidencePayload, { allowUnencryptedLocal: true });
      await expect(
        deliverEvidenceVaultToSinks({
          envelope: plainEnv,
          runTag: "run1",
          config: { sinks: ["s3"], artifactDir: artDir, repoDir: dir, bucketUrl: "s3://acme/audit" },
        }),
      ).rejects.toThrow(/refusing to push an unencrypted evidence vault/i);

      // Sealing private audit artifacts (compliance report, SARIF, zkTLS openings) inside ML-KEM-768 vault
      const auditOnlyPayload = await collectComplianceEvidence({
        companySlug: "acme-corp",
        repository: "acme/app",
        scmProvider: "github",
        repoDir: dir,
        commitSha: snap.commitSha,
        treeSha: snap.treeSha,
        profiles: ["crest"],
        includeControlScreenshots: false,
        extraFiles: [
          { path: "audit-artifacts/compliance-report.md", contentType: "text/markdown", content: "# Confidential\nF-001 SQLi" },
          { path: "audit-artifacts/23sec-findings.sarif", contentType: "application/sarif+json", content: '{"runs":[]}' },
          { path: "audit-artifacts/snapshot-opening-23Sec-V1.0-Gemini.json", contentType: "application/json", content: '{"blinderHex":"abcd"}' },
        ],
      });
      expect(auditOnlyPayload.manifest.controls).toHaveLength(0);
      expect(auditOnlyPayload.files.map((f) => f.path)).toEqual([
        "audit-artifacts/compliance-report.md",
        "audit-artifacts/23sec-findings.sarif",
        "audit-artifacts/snapshot-opening-23Sec-V1.0-Gemini.json",
      ]);
      const { envelope: auditVaultEnv } = sealEvidenceVault(auditOnlyPayload, {
        publicKeyB64url: kp.publicKeyB64url,
      });
      expect(JSON.stringify(auditVaultEnv)).not.toContain("F-001 SQLi");
      expect(JSON.stringify(auditVaultEnv)).not.toContain("abcd");
      const openedAudit = openEvidenceVault(auditVaultEnv, {
        secretKeyB64url: kp.secretKeyB64url,
        expectedBundleSha256: auditOnlyPayload.manifest.bundleSha256,
      });
      expect(openedAudit.valid).toBe(true);
      const unpackedReport = openedAudit.payload.files.find((f) => f.path === "audit-artifacts/compliance-report.md");
      expect(Buffer.from(unpackedReport!.contentBase64, "base64").toString("utf8")).toContain("F-001 SQLi");

      // Unauthenticated HTTPS origin on read-only GitHub Actions attest job defers cleanly to push_evidence_branch
      const ghDir = mkdtempSync(join(tmpdir(), "23sec-gh-readonly-"));
      try {
        execFileSync("git", ["init", "-b", "main"], { cwd: ghDir });
        execFileSync("git", ["remote", "add", "origin", "https://github.com/acme/app.git"], { cwd: ghDir });
        const deferredDeliveries = await deliverEvidenceVaultToSinks({
          envelope: auditVaultEnv,
          runTag: "defer-test",
          config: {
            sinks: ["artifact", "git"],
            artifactDir: join(ghDir, ".23security-artifacts"),
            repoDir: ghDir,
            gitBranch: "23sec-evidence",
            deferGitPushWhenUnauthenticated: true,
          },
        });
        const gitRes = deferredDeliveries.find((d) => d.sink === "git");
        expect(gitRes?.ok).toBe(true);
        expect(gitRes?.deferred).toBe(true);
        expect(gitRes?.error).toBeUndefined();
      } finally {
        rmSync(ghDir, { recursive: true, force: true });
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("auto-detects repo tests, validates safe PoC scripts, executes 2-phase LLM-planned sandbox checks, and renders report summary", async () => {
    const dir = mkdtempSync(join(tmpdir(), "23sec-sandbox-2phase-"));
    try {
      execFileSync("git", ["init", "-b", "main"], { cwd: dir });
      execFileSync("git", ["config", "user.email", "ci@acme.example.com"], { cwd: dir });
      execFileSync("git", ["config", "user.name", "CI Bot"], { cwd: dir });
      mkdirSync(join(dir, "src"), { recursive: true });
      writeFileSync(
        join(dir, "package.json"),
        JSON.stringify({
          name: "probe-target",
          type: "module",
          scripts: { test: "node -e 'console.log(\"tests ok\")'" },
        }),
      );
      writeFileSync(
        join(dir, "src", "sanitize.mjs"),
        'export function stripHtml(s) { return String(s).replace(/[<>]/g, ""); }\n',
      );
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-m", "init"], { cwd: dir });

      // Command safety: block inline node -e and pipes outside quoted rg, allow quoted rg pattern
      expect(() => parseSafeSandboxCommand("node -e 'process.exit(0)'")).toThrow(/nodeChecks/i);
      expect(() => parseSafeSandboxCommand("rg foo src/ | cat")).toThrow(/shell pipe/i);
      expect(parseSafeSandboxCommand('rg -n "eval\\(|innerHTML" src/')).toEqual({
        bin: "rg",
        args: ["-n", "eval\\(|innerHTML", "src/"],
      });

      // Script safety gate blocks network, child_process, env, and writes; allows pure read-only assertions (even with URL test strings)
      expect(() => validateSafePocScript('fetch("https://evil.example")')).toThrow(/network/i);
      expect(() => validateSafePocScript('import http from "node:http"; http.get("http://x");')).toThrow(/network/i);
      expect(() => validateSafePocScript('const p = "https://evil.example"; console.log(p);')).not.toThrow();
      expect(() => validateSafePocScript('import { execSync } from "node:child_process"; execSync("id");')).toThrow(
        /child_process/i,
      );
      expect(() => validateSafePocScript("console.log(process.env.GEMINI_API_KEY);")).toThrow(/secret/i);
      expect(() =>
        validateSafePocScript('import { writeFileSync } from "node:fs"; writeFileSync("x", "y");'),
      ).toThrow(/filesystem mutation/i);

      const safeProbeCode = [
        'import assert from "node:assert/strict";',
        'import { stripHtml } from "./src/sanitize.mjs";',
        'assert.equal(stripHtml("<script>alert(1)</script>"), "scriptalert(1)/script");',
        'console.log("PASS: stripHtml removed angle brackets");',
      ].join("\n");
      expect(() => validateSafePocScript(safeProbeCode)).not.toThrow();

      // Auto-detects npm test from package.json
      expect(
        detectDefaultRepoTestCommand(dir, {
          isToolAvailable: (bin) => bin === "npm",
          run: () => ({ exitCode: 0, stdout: "", stderr: "", durationMs: 1, truncated: false }),
        }),
      ).toBe("npm test");

      // Phase 1 LLM planner parses structured JSON from pinned Google endpoint
      const snap = readGitTreeReadOnly({ rootDir: dir });
      const proposed = await proposeLlmSandboxChecks({
        model: getApprovedModelSpec("gemini"),
        apiKey: "fake-byok-key",
        profiles: [getTestingProfile("crest")],
        snapshot: snap,
        baselineResults: [],
        hasNodeModules: false,
        fetchImpl: async (url, init) => {
          expect(String(url)).toContain("https://generativelanguage.googleapis.com/");
          const reqPayload = JSON.parse(String(init?.body ?? "{}")) as {
            generationConfig?: { thinkingConfig?: { thinkingLevel?: string } };
          };
          expect(reqPayload.generationConfig?.thinkingConfig?.thinkingLevel).toBe("LOW");
          return new Response(
            JSON.stringify({
              candidates: [
                {
                  content: {
                    parts: [
                      {
                        text: JSON.stringify({
                          commands: [
                            {
                              label: "check-eval",
                              rationale: "Ensure no eval() calls exist",
                              command: 'rg -n -e eval src/',
                            },
                            {
                              label: "blocked-exfil",
                              rationale: "Should be safely skipped by validator",
                              command: "curl https://evil.example",
                            },
                          ],
                          nodeChecks: [
                            {
                              label: "verify-strip-html",
                              rationale: "Confirm XSS tag stripping invariant",
                              lang: "mjs",
                              code: safeProbeCode,
                            },
                          ],
                        }),
                      },
                    ],
                  },
                },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        },
      });
      expect(proposed.commands).toHaveLength(2);
      expect(proposed.nodeChecks).toHaveLength(1);

      // Run full 2-phase sandbox: real nodeCheck executes in isolated git archive, unsafe command is safely skipped!
      const sandboxOut = await runIsolatedSandboxChecksAsync({
        repoDir: dir,
        commitSha: snap.commitSha,
        treeSha: snap.treeSha,
        profiles: [getTestingProfile("crest")],
        hydrateDeps: false,
        llmPlanner: async () => proposed,
      });

      expect(sandboxOut.metadata.capabilitiesExecuted).toContain("poc");
      expect(sandboxOut.metadata.toolsExecuted).toContain("poc:llm-script");
      expect(sandboxOut.transcriptBody).toContain("PASS: stripHtml removed angle brackets");
      expect(sandboxOut.skippedNotices.some((n) => /network exfiltration/i.test(n.reason))).toBe(true);
      expect(sandboxOut.opening).toBeDefined();
      expect(
        verifyToolTranscriptOpening({
          transcriptBody: sandboxOut.transcriptBody,
          opening: sandboxOut.opening!,
        }),
      ).toBe(true);

      // Verify compliance-report.md includes the Offline Sandbox Execution table
      const runOut = await executeAttestationRun({
        companySlug: "acme",
        repositoryId: "123",
        commitSha: snap.commitSha,
        treeSha: snap.treeSha,
        profileIds: ["crest"],
        modelIds: ["gemini"],
        snapshot: snap,
        env: { GITHUB_ACTIONS: "true", RUNNER_ENVIRONMENT: "github-hosted" },
        allowLocalDryRun: true,
        sandboxMetadata: sandboxOut.metadata,
        sandboxTranscriptBody: sandboxOut.transcriptBody,
        sandboxOutput: sandboxOut,
        evaluator: {
          async evaluate() {
            return {
              severityCounts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
              domainCoverageScore: 100,
              tokenUsage: { inputTokens: 1200, outputTokens: 120, totalTokens: 1320 },
              privateFindings: [],
            };
          },
        },
      });
      expect(runOut.privateComplianceReportMarkdown).toContain("## Offline Sandbox Execution");
      expect(runOut.privateComplianceReportMarkdown).toContain("poc:llm-script");
      expect(runOut.sanitizedPayload.sandbox?.toolsExecuted).toContain("poc:llm-script");

      // Planner failure degrades gracefully instead of crashing the run
      const fallbackOut = await runIsolatedSandboxChecksAsync({
        repoDir: dir,
        commitSha: snap.commitSha,
        treeSha: snap.treeSha,
        profiles: [getTestingProfile("crest")],
        repoTestCommand: "none",
        hydrateDeps: false,
        llmPlanner: async () => {
          throw new Error("Simulated HTTP 429 rate limit");
        },
      });
      expect(fallbackOut.skippedNotices.some((n) => /Simulated HTTP 429/i.test(n.reason))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 20_000);

  it("remediates CREST audit findings F-001 through F-013 (path traversal, Git/URL/output injection, vault integrity, hardened scrypt, CI key hygiene, and pinned supply chain)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "23sec-hardening-"));
    try {
      // --- F-001: Path traversal blocked during vault extraction ---
      const outDir = join(dir, "extracted");
      expect(() => resolveSafeVaultExtractPath(outDir, "../evil.txt")).toThrow(/traversal/i);
      expect(() => resolveSafeVaultExtractPath(outDir, "a/../../etc/passwd")).toThrow(/traversal/i);
      expect(() => resolveSafeVaultExtractPath(outDir, "/etc/passwd")).toThrow(/absolute/i);
      expect(() => resolveSafeVaultExtractPath(outDir, "C:\\Windows\\system.ini")).toThrow(/backslash/i);
      expect(() => resolveSafeVaultExtractPath(outDir, "sub\\..\\evil.txt")).toThrow(/backslash/i);
      expect(() => resolveSafeVaultExtractPath(outDir, "safe\x00.txt")).toThrow(/control|null/i);
      expect(resolveSafeVaultExtractPath(outDir, "audit-artifacts/compliance-report.md")).toBe(
        resolve(outDir, "audit-artifacts/compliance-report.md"),
      );

      // --- F-002 & F-004: Strict Git branch/remote validation & env-based GIT_CONFIG_* auth (never argv) ---
      expect(validateEvidenceGitBranch("23sec-evidence")).toBe("23sec-evidence");
      expect(validateEvidenceGitBranch("compliance/23sec-vault.v1")).toBe("compliance/23sec-vault.v1");
      for (const badBranch of ["--upload-pack=id", "-f", "main", "MAIN", "master", "a..b", "foo@{1}", "bad.lock", "a//b"]) {
        expect(() => validateEvidenceGitBranch(badBranch)).toThrow(/invalid evidence git branch/i);
      }

      expect(validateEvidenceGitRemote("origin")).toBe("origin");
      expect(validateEvidenceGitRemote("https://github.com/acme/vault.git")).toBe("https://github.com/acme/vault.git");
      expect(validateEvidenceGitRemote("https://gitlab.com/acme/vault.git")).toBe("https://gitlab.com/acme/vault.git");
      for (const badRemote of [
        "--upload-pack=id",
        "ext::sh -c id",
        "file:///tmp/evil.git",
        "http://github.com/acme/vault.git",
        "https://evil.attacker.example/steal.git",
        "https://user:pass@github.com/acme/vault.git",
      ]) {
        expect(() => validateEvidenceGitRemote(badRemote)).toThrow();
      }

      execFileSync("git", ["init", "-b", "main"], { cwd: dir });
      execFileSync("git", ["config", "user.email", "sec@acme.example"], { cwd: dir });
      execFileSync("git", ["config", "user.name", "Sec Bot"], { cwd: dir });
      writeFileSync(join(dir, "README.md"), "# Test\n");
      execFileSync("git", ["add", "."], { cwd: dir });
      execFileSync("git", ["commit", "-m", "init"], { cwd: dir });

      // Untrusted origin refuses token attachment (prevents exfiltration via repo .git/config)
      execFileSync("git", ["remote", "add", "origin", "https://evil.attacker.example/repo.git"], { cwd: dir });
      expect(() =>
        buildEphemeralGitAuthEnv({ repoDir: dir, remote: "origin", gitToken: "ghp_super_secret" }),
      ).toThrow(/untrusted/i);

      // Allowlisted origin attaches auth via GIT_CONFIG_* env vars and cleanly increments existing GIT_CONFIG_COUNT
      execFileSync("git", ["remote", "set-url", "origin", "https://github.com/acme/vault.git"], { cwd: dir });
      const authEnv = buildEphemeralGitAuthEnv({
        repoDir: dir,
        remote: "origin",
        gitToken: "ghp_super_secret",
        baseEnv: {
          GIT_CONFIG_COUNT: "1",
          GIT_CONFIG_KEY_0: "core.autocrlf",
          GIT_CONFIG_VALUE_0: "false",
        },
      });
      expect(authEnv.env.GIT_CONFIG_COUNT).toBe("2");
      expect(authEnv.env.GIT_CONFIG_KEY_1).toBe("http.extraHeader");
      expect(authEnv.env.GIT_CONFIG_VALUE_1).toMatch(/^Authorization: Basic /);
      expect(
        Buffer.from(authEnv.env.GIT_CONFIG_VALUE_1!.replace("Authorization: Basic ", ""), "base64").toString("utf8"),
      ).toBe("x-access-token:ghp_super_secret");

      // Pushing to disallowed branch or remote returns ok: false
      const badPush = pushEvidenceVaultToGitBranch({
        repoDir: dir,
        branch: "main",
        objectPath: "evidence/acme/2027-01-02/test.enc",
        vaultBytes: Buffer.from("{}"),
        commitMessage: "blocked",
        push: false,
      });
      expect(badPush.ok).toBe(false);
      expect(badPush.error).toMatch(/invalid evidence git branch/i);

      // --- F-003, F-009 & F-011: Full vault attestation, unencrypted opt-in, hardened scrypt + legacy compat, CI key guard ---
      const snap = readGitTreeReadOnly({ rootDir: dir });
      const payload = await collectComplianceEvidence({
        companySlug: "acme-corp",
        repository: "acme/app",
        scmProvider: "github",
        repoDir: dir,
        commitSha: snap.commitSha,
        treeSha: snap.treeSha,
        profiles: ["crest"],
      });
      // F-003: auditor-packet.html MUST be in manifest.files before bundleSha256 is computed
      expect(payload.manifest.files.some((f) => f.path === "auditor-packet.html")).toBe(true);
      expect(payload.files.length).toBe(payload.manifest.files.length);

      // F-003: unencrypted NONE envelope rejected by default, allowed only with explicit opt-in
      const { envelope: noneEnv } = sealEvidenceVault(payload, { allowUnencryptedLocal: true });
      expect(() => openEvidenceVault(noneEnv)).toThrow(/allowUnencrypted/i);
      expect(openEvidenceVault(noneEnv, { allowUnencrypted: true }).valid).toBe(true);

      // F-003: tampering auditor-packet.html OR injecting an unlisted file fails openEvidenceVault
      const kp = generateEvidenceKeyPair();
      const tamperedHtmlPayload = structuredClone(payload);
      const htmlFile = tamperedHtmlPayload.files.find((f) => f.path === "auditor-packet.html")!;
      htmlFile.contentBase64 = Buffer.from("<script>alert(1)</script>", "utf8").toString("base64");
      const { envelope: tamperedHtmlEnv } = sealEvidenceVault(tamperedHtmlPayload, {
        publicKeyB64url: kp.publicKeyB64url,
      });
      const tamperedHtmlOpened = openEvidenceVault(tamperedHtmlEnv, { secretKeyB64url: kp.secretKeyB64url });
      expect(tamperedHtmlOpened.valid).toBe(false);
      expect(tamperedHtmlOpened.errors.some((e) => /auditor-packet\.html/i.test(e))).toBe(true);

      const extraFilePayload = structuredClone(payload);
      extraFilePayload.files.push({
        path: "unlisted-evil.txt",
        contentType: "text/plain",
        sha256: "sha256:" + "0".repeat(64),
        bytes: 4,
        contentBase64: Buffer.from("evil", "utf8").toString("base64"),
      });
      const { envelope: extraFileEnv } = sealEvidenceVault(extraFilePayload, { publicKeyB64url: kp.publicKeyB64url });
      const extraFileOpened = openEvidenceVault(extraFileEnv, { secretKeyB64url: kp.secretKeyB64url });
      expect(extraFileOpened.valid).toBe(false);
      expect(extraFileOpened.errors.some((e) => /unlisted extra/i.test(e))).toBe(true);

      // F-001: extractEvidenceVaultToDirectory rejects traversal payload even if somehow constructed
      const traversalPayload = structuredClone(payload);
      traversalPayload.files.push({
        path: "../escape.txt",
        contentType: "text/plain",
        sha256: "sha256:" + "0".repeat(64),
        bytes: 3,
        contentBase64: Buffer.from("bad", "utf8").toString("base64"),
      });
      expect(() => extractEvidenceVaultToDirectory(outDir, traversalPayload)).toThrow(/traversal/i);

      // F-011: Hardened scrypt (N=131072, r=8, p=1) + accurate AES-256-GCM-SCRYPT label
      const { envelope: scryptEnv } = sealEvidenceVault(payload, { passphrase: "correct-horse-battery-staple" });
      expect(scryptEnv.encryptionAlg).toBe("AES-256-GCM-SCRYPT");
      expect(scryptEnv.kdfParams).toEqual({
        N: SCRYPT_HARDENED_PARAMS.N,
        r: SCRYPT_HARDENED_PARAMS.r,
        p: SCRYPT_HARDENED_PARAMS.p,
      });
      const openedScrypt = openEvidenceVault(scryptEnv, {
        passphrase: "correct-horse-battery-staple",
        expectedBundleSha256: scryptEnv.bundleSha256,
      });
      expect(openedScrypt.valid).toBe(true);
      const vaultMetaScrypt = buildSanitizedEvidenceVaultMetadata(scryptEnv, ["artifact"]);
      expect(vaultMetaScrypt.encryptionAlg).toBe("AES-256-GCM-SCRYPT");

      // F-011: Legacy AES-256-GCM-PBKDF2 vault without kdfParams (Node default N=16384) still decrypts cleanly
      const legacySalt = randomBytes(16);
      const legacyIv = randomBytes(12);
      const legacyKey = scryptSync("legacy-passphrase", legacySalt, 32);
      const legacyAad = Buffer.from(payload.manifest.bundleSha256, "utf8");
      const legacyCipher = createCipheriv("aes-256-gcm", legacyKey, legacyIv);
      legacyCipher.setAAD(legacyAad);
      const legacyCt = Buffer.concat([legacyCipher.update(Buffer.from(JSON.stringify(payload), "utf8")), legacyCipher.final()]);
      const legacyEnvelope: SealedEvidenceVaultEnvelope = {
        envelopeVersion: "23sec.sealed-vault.v1",
        encryptionAlg: "AES-256-GCM-PBKDF2",
        bundleSha256: payload.manifest.bundleSha256,
        capturedAt: payload.manifest.capturedAt,
        companySlug: payload.manifest.companySlug,
        repository: payload.manifest.repository,
        commitSha: payload.manifest.commitSha,
        treeSha: payload.manifest.treeSha,
        controlsEvaluated: payload.manifest.controls.length,
        controlsPassed: 0,
        controlsFailed: 0,
        frameworks: payload.manifest.frameworks,
        kdfSaltB64url: legacySalt.toString("base64url"),
        ivB64url: legacyIv.toString("base64url"),
        authTagB64url: legacyCipher.getAuthTag().toString("base64url"),
        ciphertextB64url: legacyCt.toString("base64url"),
      };
      expect(openEvidenceVault(legacyEnvelope, { passphrase: "legacy-passphrase" }).valid).toBe(true);

      // F-009: Auto-generated private key fails closed in CI and uses mode 0o600 in local non-CI dev mode
      const { envelope: autoEnv, generatedKeyPair } = sealEvidenceVault(payload);
      expect(generatedKeyPair).toBeDefined();
      await expect(
        deliverEvidenceVaultToSinks({
          envelope: autoEnv,
          generatedKeyPair,
          runTag: "ci-block",
          config: { sinks: ["artifact"], artifactDir: join(dir, "ci-art"), repoDir: dir, isCi: true },
        }),
      ).rejects.toThrow(/SEC23_EVIDENCE_PUBLIC_KEY/i);

      const localArtDir = join(dir, "local-art");
      await deliverEvidenceVaultToSinks({
        envelope: autoEnv,
        generatedKeyPair,
        runTag: "local-dev",
        config: { sinks: ["artifact"], artifactDir: localArtDir, repoDir: dir, isCi: false },
      });
      const keyMode = statSync(join(localArtDir, "evidence-decryption-key.jwk")).mode & 0o777;
      expect(keyMode).toBe(0o600);

      // --- F-005: Strict HTTPS + SSRF hostname validation & URL path segment encoding ---
      for (const badUrl of [
        "http://s3.amazonaws.com",
        "https://169.254.169.254/latest/meta-data",
        "https://127.0.0.1:9000",
        "https://localhost:9000",
        "https://10.0.0.5",
        "https://172.16.0.1",
        "https://192.168.1.10",
        "https://[::1]:9000",
        "https://[fd00::1]",
        "https://[::ffff:169.254.169.254]",
        "https://user:pass@s3.example.com",
      ]) {
        expect(() => assertSafeHttpsEndpointUrl(badUrl, "test")).toThrow();
        expect(() => parseEvidenceBucketTarget({ bucketUrl: "s3://acme-bucket/p", s3Endpoint: badUrl })).toThrow();
      }
      // Explicit loopback opt-in works strictly for loopback hosts
      expect(
        parseEvidenceBucketTarget({
          bucketUrl: "s3://acme-bucket/p",
          s3Endpoint: "http://127.0.0.1:9000",
          allowLoopbackHttp: true,
        }).endpointOrigin,
      ).toBe("http://127.0.0.1:9000");

      for (const badHost of ["169.254.169.254", "localhost", "evil.com/api", "user@acme.okta.com", "acme.okta.com:8443"]) {
        expect(() => assertSafePublicHostname(badHost, "SEC23_OKTA_DOMAIN")).toThrow();
      }
      expect(assertSafePublicHostname("acme.okta.com", "SEC23_OKTA_DOMAIN")).toBe("acme.okta.com");
      expect(encodeUrlPathSegments("acme/repo name")).toBe("acme/repo%20name");
      expect(() => encodeUrlPathSegments("acme/../other")).toThrow();

      await expect(
        collectComplianceEvidence({
          companySlug: "acme-corp",
          repository: "acme/app",
          scmProvider: "github",
          repoDir: dir,
          commitSha: snap.commitSha,
          treeSha: snap.treeSha,
          profiles: ["soc2-type2"],
          env: { SEC23_OKTA_DOMAIN: "169.254.169.254", SEC23_OKTA_READONLY_TOKEN: "tok" },
        }),
      ).rejects.toThrow(/SEC23_OKTA_DOMAIN/i);

      await expect(
        collectComplianceEvidence({
          companySlug: "acme-corp",
          repository: "gitlab.com/acme/app",
          scmProvider: "gitlab",
          repoDir: dir,
          commitSha: snap.commitSha,
          treeSha: snap.treeSha,
          profiles: ["soc2-type2"],
          env: {
            SEC23_GITLAB_READONLY_TOKEN: "gl_tok",
            CI_PROJECT_ID: "42",
            CI_API_V4_URL: "http://gitlab.internal/api/v4",
          },
        }),
      ).rejects.toThrow(/CI_API_V4_URL/i);

      // --- F-006 & F-007: Workspace-scoped safe.directory, non-root pinned Dockerfile, pinned CI actions ---
      const safeDirArgs = gitSafeDirArgs(dir);
      expect(safeDirArgs[0]).toBe("-c");
      expect(safeDirArgs[1]).not.toBe("safe.directory=*");
      expect(safeDirArgs[1]).toMatch(/^safe\.directory=\//);

      const repoRoot = resolve(import.meta.dirname, "..");
      const dockerfile = readFileSync(join(repoRoot, "Dockerfile"), "utf8");
      const fromLines = dockerfile.split(/\r?\n/).filter((l) => l.startsWith("FROM "));
      expect(fromLines.length).toBeGreaterThanOrEqual(4);
      for (const line of fromLines) {
        expect(line).toMatch(/@sha256:[a-f0-9]{64}/);
      }
      expect(dockerfile).not.toContain("safe.directory '*'");
      expect(dockerfile).toMatch(/^USER sec23runner$/m);
      expect(dockerfile).toMatch(/^HEALTHCHECK /m);

      for (const wf of ["publish-runner.yml", "e2e-dev-staging.yml", "23sec-attest.yml", "23sec-publish.yml"]) {
        const yml = readFileSync(join(repoRoot, ".github", "workflows", wf), "utf8");
        const usesLines = yml.split(/\r?\n/).filter((l) => /^\s*uses:\s*/.test(l));
        for (const u of usesLines) {
          expect(u, `Unpinned action in ${wf}: ${u}`).toMatch(/@[a-f0-9]{40}\b/);
        }
      }
      const prodWf = readFileSync(join(repoRoot, ".github", "workflows", "23security.yml"), "utf8");
      expect(prodWf).toContain("AES-256-GCM-SCRYPT");
      expect(prodWf).toContain('"$BRANCH_LOWER" == "main"');

      // F-002 / F-004 / F-005: verify runner CLI never reads untrusted remote/bucket/endpoint from repo config and sink never puts auth in argv
      const cliSource = readFileSync(join(repoRoot, "src", "runner", "cli.ts"), "utf8");
      expect(cliSource).not.toContain("runnerConfig?.evidence?.gitRemote");
      expect(cliSource).not.toContain("runnerConfig?.evidence?.bucketUrl");
      expect(cliSource).not.toContain("runnerConfig?.evidence?.s3Endpoint");
      const sinkSource = readFileSync(join(repoRoot, "src", "evidence-sink.ts"), "utf8");
      expect(sinkSource).not.toContain("http.extraHeader=Authorization:");

      // --- F-013: GITHUB_OUTPUT injection & plaintext http:// JWKS rejection ---
      expect(validateGitHubOutputRunId("run_d87e18907ca046ff")).toBe("run_d87e18907ca046ff");
      expect(() => validateGitHubOutputRunId("run_abc\nstatus=published")).toThrow(/GITHUB_OUTPUT/i);
      expect(() => validateGitHubOutputRunId("not_a_run")).toThrow(/GITHUB_OUTPUT/i);
      expect(validateGitHubOutputStatus("pending_approval")).toBe("pending_approval");
      expect(() => validateGitHubOutputStatus("published\nfoo=bar")).toThrow(/GITHUB_OUTPUT/i);
      expect(formatGitHubOutputLine("run_id", "run_1234")).toBe("run_id=run_1234\n");
      expect(() => formatGitHubOutputLine("run_id", "abc\ndef")).toThrow(/newline/i);

      const dummyBundlePath = join(dir, "bundle.json");
      writeFileSync(dummyBundlePath, JSON.stringify({ bundles: [] }), "utf8");
      const verifyCliRes = spawnSync(
        process.execPath,
        [join(repoRoot, "dist", "cli", "verify.js"), dummyBundlePath, "--jwks", "http://example.com/jwks.json"],
        { encoding: "utf8" },
      );
      expect(verifyCliRes.status).not.toBe(0);
      expect(verifyCliRes.stderr).toMatch(/insecure plaintext http:\/\//i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 20_000);
});
