import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { webcrypto } from "node:crypto";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it, vi } from "vitest";
import {
  APPROVED_MODEL_IDS,
  assertUntamperedRunnerEnvironment,
  getApprovedModelSpec,
} from "../src/models.js";
import { TESTING_PROFILES, computePromptDigest } from "../src/profiles.js";
import { compute23SecScore } from "../src/scoring.js";
import { readOptionalCompanyProfile, validateSanitizedRunPayload } from "../src/sanitizer.js";
import { readRepositoryReadOnly } from "../src/repo-reader.js";
import {
  executeAttestationRun,
  ModelEvaluator,
  OfficialProviderEvaluator,
  runPlatformPreflightCheck,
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

  it("strictly enforces approved V1.0 models and rejects unapproved models", () => {
    expect(APPROVED_MODEL_IDS).toEqual(["gemini-neon xhard", "opus 5.6 max", "Astra 6.3 max"]);
    expect(getApprovedModelSpec("gemini-neon xhard").scoreIdentifier).toBe("23Sec-V1.0-Gemini");
    expect(getApprovedModelSpec("opus 5.6 max").scoreIdentifier).toBe("23Sec-V1.0-Opus");
    expect(getApprovedModelSpec("Astra 6.3 max").scoreIdentifier).toBe("23Sec-V1.0-Astra");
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
          modelId: "gemini-neon xhard",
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
      modelIds: ["gemini-neon xhard", "opus 5.6 max", "Astra 6.3 max"],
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
      modelId: "gemini-neon xhard",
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
        model: getApprovedModelSpec("opus 5.6 max"),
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
    const spec = getApprovedModelSpec("opus 5.6 max");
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
});
