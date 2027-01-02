import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { webcrypto } from "node:crypto";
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
} from "../src/models.js";
import { TESTING_PROFILES, computePromptDigest } from "../src/profiles.js";
import { compute23SecScore } from "../src/scoring.js";
import { readOptionalCompanyProfile, validateSanitizedRunPayload } from "../src/sanitizer.js";
import { readRepositoryReadOnly } from "../src/repo-reader.js";
import {
  computeBlindedBlake3Commitment,
  normalizeGitRepositoryUrl,
  readGitTreeReadOnly,
  verifyGitRepositoryAgainstOpening,
} from "../src/git-snapshot.js";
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
  runPlatformPreflightCheck,
  ZkTlsProverEvaluator,
} from "../src/runner/engine.js";
import {
  canonicalJson,
  SignedAttestationBundle,
  verifySignedAttestationBundle,
} from "../src/crypto.js";

describe("23security-actions core security guarantees", () => {
  it("publishes all 16 versioned methodology-aligned profiles with deterministic SHA-256 digests", () => {
    expect(TESTING_PROFILES).toHaveLength(16);
    const ids = new Set(TESTING_PROFILES.map((p) => p.id));
    expect(ids.size).toBe(16);
    for (const profile of TESTING_PROFILES) {
      expect(profile.version).toBe("1.0.0");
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
          severityCounts: { critical: 0, high: highCount, medium: 1, low: 2, info: 3 },
          domainCoverageScore: 95,
          tokenUsage: { inputTokens: 10000, outputTokens: 1500, totalTokens: 11500 },
          privateFindings: [
            {
              id: "F-001",
              severity: highCount > 0 ? "high" : "medium",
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

  it("calls Anthropic 2026-10-21 with claude-haiku-5-5, effort low, streaming JSON schema, and parses SSE thinking+text streams", async () => {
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
      expect(req.body.model).toBe("claude-haiku-5-5");
      expect(req.body.max_tokens).toBe(128000);
      expect(req.body.stream).toBe(true);
      expect(req.body.temperature).toBeUndefined();
      const outputConfig = req.body.output_config as { effort?: string; format?: { type?: string; schema?: unknown } };
      expect(outputConfig.effort).toBe("low");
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
});
