import { createHash, createHmac, randomBytes, webcrypto } from "node:crypto";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { canonicalJson, type JwksDocument, type SignedAttestationBundle } from "../src/crypto.js";
import { compute23SecScore } from "../src/scoring.js";
import { validateSanitizedRunPayload, type SanitizedRunPayload } from "../src/sanitizer.js";
import type { SignedZkTlsReceipt } from "../src/zktls.js";

const REPO_ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const RUNNER_CLI = join(REPO_ROOT, "dist", "runner", "cli.js");
const VERIFY_CLI = join(REPO_ROOT, "dist", "cli", "verify.js");

function resolveRustBin(name: string, envOverride?: string): string {
  if (envOverride?.trim() && existsSync(envOverride.trim())) {
    return envOverride.trim();
  }
  const candidates = [
    join(REPO_ROOT, "zktls", "target", "release", name),
    join(REPO_ROOT, "zktls", "target", "debug", name),
    join("/usr/local/bin", name),
  ];
  for (const cand of candidates) {
    if (existsSync(cand)) return cand;
  }
  throw new Error(
    `Missing Rust binary "${name}". Build it first via: cargo build --release --manifest-path zktls/Cargo.toml`,
  );
}

function signTicket(payload: Record<string, unknown>, secret: string): string {
  const payloadB64 = Buffer.from(canonicalJson(payload), "utf8").toString("base64url");
  const sigB64 = createHmac("sha256", secret).update(payloadB64, "utf8").digest("base64url");
  return `${payloadB64}.${sigB64}`;
}

function verifyReceiptHmac(receipt: SignedZkTlsReceipt, secret: string): boolean {
  const canonical = canonicalJson(receipt.payload);
  const expected = createHmac("sha256", secret)
    .update("23sec-zktls-receipt-v1:", "utf8")
    .update(receipt.kid, "utf8")
    .update(":", "utf8")
    .update(canonical, "utf8")
    .digest("base64url");
  return expected === receipt.macB64url;
}

async function readBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
  }
  return Buffer.concat(chunks);
}

async function waitForHealth(url: string, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // Wait for server startup
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for verifier health at ${url}`);
}

async function findFreePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close(() => reject(new Error("Failed to resolve free port")));
        return;
      }
      const { port } = addr;
      srv.close(() => resolvePort(port));
    });
    srv.on("error", reject);
  });
}

function runNodeCli(
  scriptPath: string,
  args: string[],
  options: { cwd: string; env: Record<string, string | undefined>; timeoutMs?: number },
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  return new Promise((resolveRes) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      cwd: options.cwd,
      env: options.env as NodeJS.ProcessEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, options.timeoutMs ?? 150_000);

    child.stdout.on("data", (d) => outChunks.push(d));
    child.stderr.on("data", (d) => errChunks.push(d));
    child.on("close", (code) => {
      clearTimeout(timer);
      resolveRes({
        exitCode: timedOut ? 124 : (code ?? 1),
        stdout: Buffer.concat(outChunks).toString("utf8"),
        stderr: Buffer.concat(errChunks).toString("utf8"),
      });
    });
  });
}

interface DevPlatformState {
  remainingCredits: number;
  forceSubmitError: boolean;
  reservations: Map<string, { companySlug: string; status: "held" | "captured" | "released"; reason?: string }>;
  submittedRuns: Array<{
    runId: string;
    dryRun: boolean;
    sanitizedPayload: SanitizedRunPayload;
    zktlsReceipts: SignedZkTlsReceipt[];
  }>;
  s3Objects: Map<string, { bytes: Buffer; authorization: string; contentSha256: string }>;
}

const GEMINI_API_KEY = (process.env.GEMINI_API_KEY ?? "").trim();
const REQUIRE_SCANNERS = process.env.SEC23_E2E_REQUIRE_SCANNERS === "true";

describe("23security-actions Dev/Staging E2E Suite (Real Rust zkTLS + Real Gemini API + Sandbox + ML-KEM-768 Vault)", () => {
  let verifierProc: ChildProcess | undefined;
  let platformServer: Server | undefined;
  let s3Server: Server | undefined;
  let verifierPort = 0;
  let platformPort = 0;
  let s3Port = 0;
  let proverBin = "";
  let verifierBin = "";
  let sharedSecret = "";
  let workRoot = "";

  const state: DevPlatformState = {
    remainingCredits: 5,
    forceSubmitError: false,
    reservations: new Map(),
    submittedRuns: [],
    s3Objects: new Map(),
  };

  let mldsaPublicKey: Uint8Array;
  let mldsaSecretKey: Uint8Array;
  let jwksDoc: JwksDocument;

  beforeAll(async () => {
    if (!existsSync(RUNNER_CLI) || !existsSync(VERIFY_CLI)) {
      throw new Error("Run `npm run build` before `npm run test:e2e`.");
    }
    proverBin = resolveRustBin("23sec-zktls-prover", process.env.SEC23_ZKTLS_PROVER_BIN);
    verifierBin = resolveRustBin("23sec-zktls-verifier", process.env.SEC23_ZKTLS_VERIFIER_BIN);
    sharedSecret = `dev-e2e-secret-${randomBytes(24).toString("hex")}`;
    workRoot = mkdtempSync(join(tmpdir(), "23sec-dev-e2e-"));

    // Ephemeral NIST FIPS 204 ML-DSA-87 signing keypair for dev/staging platform API
    const seed = new Uint8Array(ml_dsa87.lengths.seed ?? 32);
    webcrypto.getRandomValues(seed);
    const kp = ml_dsa87.keygen(seed);
    mldsaPublicKey = kp.publicKey;
    mldsaSecretKey = kp.secretKey;
    jwksDoc = {
      keys: [
        {
          kty: "AKP",
          alg: "ML-DSA-87",
          pub: Buffer.from(mldsaPublicKey).toString("base64url"),
          kid: "23sec-mldsa87-dev-e2e",
          use: "sig",
        },
      ],
    };

    // 1. Start real Rust `23sec-zktls-verifier` (real TLS 1.3 + Mozilla root CAs -> generativelanguage.googleapis.com)
    verifierPort = await findFreePort();
    verifierProc = spawn(
      verifierBin,
      [
        "--bind-addr",
        "127.0.0.1",
        "--port",
        String(verifierPort),
        "--shared-secret",
        sharedSecret,
        "--key-id",
        "23sec-zktls-dev-e2e",
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    await waitForHealth(`http://127.0.0.1:${verifierPort}/health`);

    // 2. Start local S3-compatible SigV4 object-storage receiver
    s3Port = await findFreePort();
    s3Server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      if (req.method === "PUT" && req.url) {
        const body = await readBody(req);
        const auth = String(req.headers.authorization ?? "");
        const contentSha256 = String(req.headers["x-amz-content-sha256"] ?? "");
        const actualSha256 = createHash("sha256").update(body).digest("hex");
        if (!auth.startsWith("AWS4-HMAC-SHA256 ") || contentSha256 !== actualSha256) {
          res.writeHead(403, { "Content-Type": "text/plain" });
          res.end("Invalid SigV4 headers or content hash");
          return;
        }
        state.s3Objects.set(req.url.replace(/^\/+/, ""), {
          bytes: body,
          authorization: auth,
          contentSha256,
        });
        res.writeHead(200, { ETag: `"${actualSha256.slice(0, 32)}"` });
        res.end();
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((r) => s3Server!.listen(s3Port, "127.0.0.1", () => r()));

    // 3. Start local dev/staging Platform API server
    platformPort = await findFreePort();
    platformServer = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const sendJson = (status: number, body: unknown) => {
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(JSON.stringify(body));
      };

      try {
        if (req.method === "GET" && req.url === "/.well-known/23sec-jwks.json") {
          return sendJson(200, jwksDoc);
        }

        if (req.method === "POST" && req.url === "/api/v1/attestations/preflight") {
          const auth = String(req.headers.authorization ?? "");
          if (auth !== "Bearer 23sec_rt_dev_staging_token") {
            return sendJson(403, { error: "Invalid dev/staging run token" });
          }
          const body = JSON.parse((await readBody(req)).toString("utf8")) as {
            companySlug: string;
            repository?: string;
            scmProvider?: string;
            commitSha: string;
            treeSha: string;
            models?: string[];
            profileDigests?: string[];
            systemPromptSha256?: string;
            dryRun?: boolean;
          };

          if (body.dryRun) {
            return sendJson(200, {
              ready: true,
              dryRun: true,
              entitlementSource: "dry_run",
              companySlug: body.companySlug,
              repository: body.repository ?? "23step/e2e-fixture",
              scmProvider: body.scmProvider ?? "git",
              remainingCredits: state.remainingCredits,
            });
          }

          if (state.remainingCredits <= 0) {
            return sendJson(402, {
              ready: false,
              companySlug: body.companySlug,
              remainingCredits: 0,
              error: "No unused 23Security dev/staging run credits remain.",
            });
          }

          state.remainingCredits -= 1;
          const reservationId = `res_dev_${randomBytes(8).toString("hex")}`;
          state.reservations.set(reservationId, { companySlug: body.companySlug, status: "held" });

          const sessionTickets: Record<string, string> = {};
          const nowSecs = Math.floor(Date.now() / 1000);
          for (const modelId of body.models ?? ["gemini-neon-1-xhard"]) {
            if (modelId !== "gemini-neon-1-xhard") continue;
            sessionTickets[modelId] = signTicket(
              {
                sessionId: `ses_dev_${randomBytes(6).toString("hex")}`,
                companySlug: body.companySlug,
                repository: body.repository ?? "23step/e2e-fixture",
                commitSha: body.commitSha,
                treeSha: body.treeSha,
                modelId: "gemini-neon-1-xhard",
                scoreIdentifier: "23Sec-V1.0-Gemini",
                provider: "google",
                providerHost: "generativelanguage.googleapis.com",
                // Dev/staging E2E uses Free-Tier gemini-3.5-flash-lite over real Google TLS 1.3
                providerPath: "/v1beta/models/gemini-3.5-flash-lite:generateContent",
                profileDigests: body.profileDigests ?? [],
                systemPromptSha256: body.systemPromptSha256 ?? "",
                exp: nowSecs + 300,
              },
              sharedSecret,
            );
          }

          return sendJson(200, {
            ready: true,
            dryRun: false,
            entitlementSource: "credit",
            reservationId,
            companySlug: body.companySlug,
            repository: body.repository ?? "23step/e2e-fixture",
            scmProvider: body.scmProvider ?? "git",
            remainingCredits: state.remainingCredits,
            verifierWsUrl: `ws://127.0.0.1:${verifierPort}/api/v1/zktls/session`,
            sessionTickets,
          });
        }

        if (req.method === "POST" && req.url === "/api/v1/attestations/preflight/release") {
          const body = JSON.parse((await readBody(req)).toString("utf8")) as {
            reservationId?: string;
            reason?: string;
          };
          const rec = body.reservationId ? state.reservations.get(body.reservationId) : undefined;
          if (rec && rec.status === "held") {
            rec.status = "released";
            rec.reason = body.reason;
            state.remainingCredits += 1;
            return sendJson(200, { released: true, remainingCredits: state.remainingCredits });
          }
          return sendJson(200, { released: false, remainingCredits: state.remainingCredits });
        }

        if (req.method === "POST" && req.url === "/api/v1/attestations/submit") {
          if (state.forceSubmitError) {
            return sendJson(503, { error: "Simulated dev/staging submission outage" });
          }
          const body = JSON.parse((await readBody(req)).toString("utf8")) as {
            sanitizedPayload: SanitizedRunPayload;
            zktlsReceipts?: SignedZkTlsReceipt[];
            reservationId?: string;
            dryRun?: boolean;
            autoPublish?: boolean;
          };

          // Enforce strict zero-leakage validation just like production
          const sanitized = validateSanitizedRunPayload(body.sanitizedPayload);
          const receipts = body.zktlsReceipts ?? [];
          if (!body.dryRun) {
            if (receipts.length === 0) {
              return sendJson(400, { error: "Missing zkTLS receipts" });
            }
            for (const receipt of receipts) {
              if (!verifyReceiptHmac(receipt, sharedSecret)) {
                return sendJson(403, { error: "Invalid zkTLS receipt HMAC signature" });
              }
            }
          }

          if (body.reservationId) {
            const rec = state.reservations.get(body.reservationId);
            if (rec && rec.status === "held") rec.status = "captured";
          }

          const runId = `run_dev_${randomBytes(8).toString("hex")}`;
          state.submittedRuns.push({
            runId,
            dryRun: Boolean(body.dryRun),
            sanitizedPayload: sanitized,
            zktlsReceipts: receipts,
          });

          const signedBundles: SignedAttestationBundle[] = [];
          if (!body.dryRun) {
            for (const mr of sanitized.modelResults) {
              const receipt = receipts.find((r) => r.payload.modelId === mr.modelId)!;
              const bundlePayload: SignedAttestationBundle["payload"] = {
                runId,
                companySlug: sanitized.companySlug,
                repositoryId: sanitized.repositoryId,
                repository: sanitized.repository,
                commitSha: sanitized.commitSha,
                actionVersion: sanitized.actionVersion,
                attestationMode: "zktls_git_lock",
                scoreIdentifier: mr.scoreIdentifier,
                modelId: mr.modelId,
                score: mr.score,
                maxScore: 950,
                grade: mr.grade,
                severityCounts: mr.severityCounts,
                domainCoverageScore: mr.domainCoverageScore,
                tokenUsage: mr.tokenUsage,
                profiles: sanitized.profiles,
                git: {
                  scmProvider: sanitized.scmProvider ?? "git",
                  repository: sanitized.repository ?? sanitized.repositoryId,
                  commitSha: sanitized.commitSha,
                  treeSha: sanitized.treeSha ?? receipt.payload.treeSha,
                  snapshotCommitment: receipt.payload.snapshotCommitment,
                  snapshotByteLength: receipt.payload.snapshotByteLength,
                  ...(sanitized.git?.fileManifestSha256
                    ? { fileManifestSha256: sanitized.git.fileManifestSha256 }
                    : {}),
                },
                ...(sanitized.sandbox ? { sandbox: sanitized.sandbox } : {}),
                ...(sanitized.evidenceVault ? { evidenceVault: sanitized.evidenceVault } : {}),
                zktls: {
                  protocol: "tlsn-proxy-tls13",
                  tlsVersion: receipt.payload.tlsVersion,
                  providerHost: receipt.payload.providerHost,
                  providerPath: receipt.payload.providerPath,
                  sessionId: receipt.payload.sessionId,
                  verifierKeyId: receipt.kid,
                  systemPromptSha256: receipt.payload.systemPromptSha256,
                  verifiedAt: receipt.payload.verifiedAt,
                },
                attestedAt: new Date().toISOString(),
              };

              const bytes = new TextEncoder().encode(canonicalJson(bundlePayload));
              const digestHex = createHash("sha256").update(bytes).digest("hex");
              const sig = ml_dsa87.sign(bytes, mldsaSecretKey);
              signedBundles.push({
                bundleVersion: "23sec.signed-bundle.v2",
                kid: "23sec-mldsa87-dev-e2e",
                alg: "ML-DSA-87",
                payload: bundlePayload,
                payloadSha256: `sha256:${digestHex}`,
                signature: Buffer.from(sig).toString("base64url"),
              });
            }
          }

          return sendJson(200, {
            runId,
            status: body.dryRun ? "dry_run" : body.autoPublish ? "published" : "pending_approval",
            dryRun: Boolean(body.dryRun),
            remainingCredits: state.remainingCredits,
            scores: sanitized.modelResults.map((mr) => {
              const recomputed = body.dryRun
                ? { score: 0, grade: "F" }
                : compute23SecScore({
                    severityCounts: mr.severityCounts,
                    domainCoverageScore: mr.domainCoverageScore,
                    averageRigorWeight: 1.0,
                  });
              return {
                scoreIdentifier: mr.scoreIdentifier,
                score: recomputed.score,
                grade: recomputed.grade,
                dryRun: Boolean(body.dryRun),
              };
            }),
            signedBundles,
          });
        }

        sendJson(404, { error: "Not found" });
      } catch (err) {
        sendJson(500, { error: err instanceof Error ? err.message : String(err) });
      }
    });
    await new Promise<void>((r) => platformServer!.listen(platformPort, "127.0.0.1", () => r()));
  });

  afterAll(async () => {
    if (verifierProc && !verifierProc.killed) {
      verifierProc.kill("SIGTERM");
    }
    if (platformServer) {
      await new Promise<void>((r) => platformServer!.close(() => r()));
    }
    if (s3Server) {
      await new Promise<void>((r) => s3Server!.close(() => r()));
    }
    if (workRoot) {
      rmSync(workRoot, { recursive: true, force: true });
    }
  });

  function createFixtureRepo(name: string, options?: { remoteUrl?: string }): { repoDir: string; bareRemoteDir: string } {
    const bareRemoteDir = join(workRoot, `${name}-remote.git`);
    const repoDir = join(workRoot, `${name}-repo`);
    mkdirSync(bareRemoteDir, { recursive: true });
    mkdirSync(repoDir, { recursive: true });
    execFileSync("git", ["init", "--bare", bareRemoteDir], { stdio: "ignore" });
    execFileSync("git", ["init", "-b", "main"], { cwd: repoDir, stdio: "ignore" });
    execFileSync("git", ["config", "user.name", "E2E Dev"], { cwd: repoDir, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", "e2e@23security.io"], { cwd: repoDir, stdio: "ignore" });
    execFileSync("git", ["remote", "add", "origin", options?.remoteUrl ?? bareRemoteDir], {
      cwd: repoDir,
      stdio: "ignore",
    });

    mkdirSync(join(repoDir, "src"), { recursive: true });
    mkdirSync(join(repoDir, "tests"), { recursive: true });
    writeFileSync(
      join(repoDir, "package.json"),
      JSON.stringify(
        {
          name: "e2e-fixture-app",
          version: "1.0.0",
          type: "module",
          scripts: {
            test: "node --test tests/security.test.mjs",
          },
        },
        null,
        2,
      ),
    );
    writeFileSync(
      join(repoDir, "src", "auth.mjs"),
      [
        "export function sanitizeHeader(value) {",
        '  return String(value ?? "").replace(/[\\r\\n]+/g, "").trim();',
        "}",
        "export function isSafeRedirectPath(path) {",
        '  return typeof path === "string" && path.startsWith("/") && !path.startsWith("//") && !path.includes("\\\\");',
        "}",
        "",
      ].join("\n"),
    );
    writeFileSync(
      join(repoDir, "tests", "security.test.mjs"),
      [
        'import test from "node:test";',
        'import assert from "node:assert/strict";',
        'import { sanitizeHeader, isSafeRedirectPath } from "../src/auth.mjs";',
        'test("sanitizeHeader strips CRLF", () => {',
        '  assert.equal(sanitizeHeader("ok\\r\\nX-Injected: 1"), "okX-Injected: 1");',
        "});",
        'test("isSafeRedirectPath blocks protocol-relative URLs", () => {',
        '  assert.equal(isSafeRedirectPath("/dashboard"), true);',
        '  assert.equal(isSafeRedirectPath("//evil.example"), false);',
        "});",
        "",
      ].join("\n"),
    );
    // Intentional Dockerfile misconfiguration so offline Trivy reports real findings
    writeFileSync(
      join(repoDir, "Dockerfile"),
      ["FROM node:latest", "WORKDIR /app", "COPY src ./src", 'CMD ["node", "src/auth.mjs"]', ""].join("\n"),
    );
    writeFileSync(join(repoDir, "CODEOWNERS"), "* @security-team\n");
    writeFileSync(join(repoDir, "SECURITY.md"), "# Security Policy\nReport vulnerabilities to security@example.com.\n");

    execFileSync("git", ["add", "."], { cwd: repoDir, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "feat: initial fixture app"], { cwd: repoDir, stdio: "ignore" });
    if (!options?.remoteUrl) {
      execFileSync("git", ["push", "-u", "origin", "main"], { cwd: repoDir, stdio: "ignore" });
    }
    return { repoDir, bareRemoteDir };
  }

  it("executes full real-Gemini Proxy-Mode TLS 1.3 zkTLS + offline sandbox + 2-phase LLM PoC + ML-KEM-768 vault (artifact/git/s3) + offline 23sec-verify unlock", async () => {
    if (!GEMINI_API_KEY) {
      console.warn("Skipping live Gemini E2E test because GEMINI_API_KEY is not set.");
      return;
    }

    state.remainingCredits = 5;
    state.forceSubmitError = false;
    const { repoDir, bareRemoteDir } = createFixtureRepo("full-live");
    const mainHeadBefore = execFileSync("git", ["rev-parse", "main"], { cwd: repoDir, encoding: "utf8" }).trim();

    // 1. Generate offline ML-KEM-768 evidence keypair using the real `23sec-verify keygen-evidence` CLI
    const keygenRes = await runNodeCli(VERIFY_CLI, ["keygen-evidence"], {
      cwd: repoDir,
      env: process.env,
    });
    expect(keygenRes.exitCode, keygenRes.stderr).toBe(0);
    const keyPair = JSON.parse(keygenRes.stdout) as { publicKeyB64url: string; secretKeyB64url: string };
    const keyJwkPath = join(workRoot, "dev-e2e-evidence-key.jwk");
    writeFileSync(keyJwkPath, keygenRes.stdout, "utf8");

    // 2. Run the real `23sec-runner attest` CLI against our local dev/staging stack + real Google Gemini API!
    const runRes = await runNodeCli(RUNNER_CLI, ["attest"], {
      cwd: repoDir,
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        SEC23_LOCAL_DEV_API: `http://127.0.0.1:${platformPort}`,
        SEC23_E2E_DEV_MODEL: "true",
        SEC23_ZKTLS_PROVER_BIN: proverBin,
        SEC23_VULN_DB_DIR: process.env.SEC23_VULN_DB_DIR ?? "/opt/23sec-vuln-db",
        SEC23_RUN_TOKEN: "23sec_rt_dev_staging_token",
        INPUT_REPOSITORY: "23step/e2e-fixture-app",
        INPUT_REPOSITORY_ID: "23step/e2e-fixture-app",
        SEC23_COMPANY_SLUG: "dev-e2e-corp",
        SEC23_PROFILES: "crest",
        SEC23_MODELS: "gemini",
        SEC23_AUTO_PUBLISH: "true",
        SEC23_SANDBOX: "true",
        SEC23_CAPTURE_EVIDENCE: "true",
        SEC23_SEAL_AUDIT_ARTIFACTS: "true",
        SEC23_EVIDENCE_SINKS: "artifact,git,s3",
        SEC23_EVIDENCE_GIT_BRANCH: "23sec-evidence",
        SEC23_EVIDENCE_BUCKET_URL: "s3://e2e-vault/dev",
        SEC23_EVIDENCE_S3_ENDPOINT: `http://127.0.0.1:${s3Port}`,
        SEC23_EVIDENCE_S3_REGION: "us-east-1",
        SEC23_EVIDENCE_ACCESS_KEY_ID: "AKIAE2EDEVKEY0000001",
        SEC23_EVIDENCE_SECRET_ACCESS_KEY: "dev-e2e-secret-access-key-0123456789",
        SEC23_EVIDENCE_PUBLIC_KEY: keyPair.publicKeyB64url,
        GEMINI_API_KEY,
      },
    });

    expect(runRes.exitCode, `STDOUT:\n${runRes.stdout}\nSTDERR:\n${runRes.stderr}`).toBe(0);
    expect(runRes.stdout).toContain("[23Security] Sandbox executed");
    expect(runRes.stdout).toContain("Evidence Delivered (artifact)");
    expect(runRes.stdout).toContain("Evidence Delivered (git)");
    expect(runRes.stdout).toContain("Evidence Delivered (s3)");
    expect(state.remainingCredits).toBe(4);

    // Verify submitted payload had zero leakage, real sandbox metadata, and ML-KEM-768 vault digest
    const submitted = state.submittedRuns[state.submittedRuns.length - 1]!;
    expect(submitted.dryRun).toBe(false);
    expect(submitted.sanitizedPayload.sandbox?.capabilitiesExecuted).toContain("repo-tests");
    expect(submitted.sanitizedPayload.sandbox?.toolsExecuted).toContain("test:npm");
    expect(submitted.sanitizedPayload.sandbox?.toolTranscriptCommitment).toMatch(/^sha256:[a-f0-9]{64}$/);
    if (REQUIRE_SCANNERS) {
      expect(submitted.sanitizedPayload.sandbox?.toolsExecuted).toContain("gitleaks");
      expect(submitted.sanitizedPayload.sandbox?.toolsExecuted).toContain("trivy");
      expect(submitted.sanitizedPayload.sandbox?.vulnDbDigest).toMatch(/^sha256:[a-f0-9]{64}$/);
    }
    expect(submitted.sanitizedPayload.evidenceVault?.encryptionAlg).toBe("ML-KEM-768-AES-256-GCM");
    expect(submitted.sanitizedPayload.evidenceVault?.sinks).toEqual(
      expect.arrayContaining(["artifact", "git", "s3"]),
    );

    // Verify byte-for-byte identical encrypted vault across ALL 3 sinks AND `main` branch completely untouched
    const artDir = join(repoDir, ".23security-artifacts");
    const artifactVaultBytes = readFileSync(join(artDir, "evidence-vault.23sec-vault.enc"));
    const mainHeadAfter = execFileSync("git", ["rev-parse", "main"], { cwd: repoDir, encoding: "utf8" }).trim();
    expect(mainHeadAfter).toBe(mainHeadBefore);

    const branchFiles = execFileSync("git", ["--git-dir", bareRemoteDir, "ls-tree", "-r", "--name-only", "23sec-evidence"], {
      encoding: "utf8",
    })
      .trim()
      .split(/\r?\n/)
      .filter(Boolean);
    expect(branchFiles).toHaveLength(1);
    const gitVaultBytes = execFileSync("git", ["--git-dir", bareRemoteDir, "show", `23sec-evidence:${branchFiles[0]}`]);
    expect(Buffer.compare(gitVaultBytes, artifactVaultBytes)).toBe(0);

    const s3Uploaded = Array.from(state.s3Objects.values())[0];
    expect(s3Uploaded).toBeDefined();
    expect(Buffer.compare(s3Uploaded!.bytes, artifactVaultBytes)).toBe(0);

    // 3. Verify EVERYTHING offline using the real `23sec-verify` CLI!
    const gitVaultFile = join(workRoot, "vault-from-git.23sec-vault.enc");
    const unpackedDir = join(workRoot, "unpacked-auditor-packet");
    writeFileSync(gitVaultFile, gitVaultBytes);

    const verifyRes = await runNodeCli(
      VERIFY_CLI,
      [
        join(artDir, "attestation.json"),
        "--jwks",
        `http://127.0.0.1:${platformPort}/.well-known/23sec-jwks.json`,
        "--allow-insecure-http",
        "--require-pqc",
        "--verify-git",
        repoDir,
        "--branch",
        "main",
        "--opening",
        join(artDir, "snapshot-opening-23Sec-V1.0-Gemini.json"),
        "--transcript",
        join(artDir, "sandbox-transcript.txt"),
        "--open-evidence",
        gitVaultFile,
        "--evidence-key",
        keyJwkPath,
        "--out-dir",
        unpackedDir,
      ],
      { cwd: repoDir, env: process.env },
    );

    expect(verifyRes.exitCode, `STDOUT:\n${verifyRes.stdout}\nSTDERR:\n${verifyRes.stderr}`).toBe(0);
    const verdict = JSON.parse(verifyRes.stdout) as {
      valid: boolean;
      results: Array<{
        valid: boolean;
        algorithm: string;
        gitAudit?: { valid: boolean };
        checks: { zktlsVerified: boolean; gitHashLocked: boolean };
      }>;
      evidenceAudit?: { valid: boolean; matchedAttestationDigest: boolean; filesVerified: number };
    };
    expect(verdict.valid).toBe(true);
    expect(verdict.results[0]?.algorithm).toBe("ML-DSA-87");
    expect(verdict.results[0]?.checks.zktlsVerified).toBe(true);
    expect(verdict.results[0]?.checks.gitHashLocked).toBe(true);
    expect(verdict.results[0]?.gitAudit?.valid).toBe(true);
    expect(verdict.evidenceAudit?.valid).toBe(true);
    expect(verdict.evidenceAudit?.matchedAttestationDigest).toBe(true);
    expect(verdict.evidenceAudit?.filesVerified).toBeGreaterThanOrEqual(7);

    // Confirm decrypted compliance-report.md contains the real sandbox execution table & sealed transcript
    const decryptedReport = readFileSync(join(unpackedDir, "audit-artifacts", "compliance-report.md"), "utf8");
    expect(decryptedReport).toContain("## Offline Sandbox Execution");
    expect(decryptedReport).toContain("test:npm");
    expect(existsSync(join(unpackedDir, "audit-artifacts", "sandbox-transcript.txt"))).toBe(true);
    expect(existsSync(join(unpackedDir, "audit-artifacts", "transcript-opening.json"))).toBe(true);
    expect(existsSync(join(unpackedDir, "screenshots", "sdlc-change-management.svg"))).toBe(true);
    expect(existsSync(join(unpackedDir, "auditor-packet.html"))).toBe(true);
  });

  it("verifies dry-run mode end-to-end with zero BYOK keys, zero LLM calls, and zero credit consumption", async () => {
    const creditsBefore = state.remainingCredits;
    const { repoDir } = createFixtureRepo("dry-run");
    const runRes = await runNodeCli(RUNNER_CLI, ["attest", "--dry-run"], {
      cwd: repoDir,
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        SEC23_LOCAL_DEV_API: `http://127.0.0.1:${platformPort}`,
        SEC23_RUN_TOKEN: "23sec_rt_dev_staging_token",
        INPUT_REPOSITORY: "23step/e2e-fixture-app",
        INPUT_REPOSITORY_ID: "23step/e2e-fixture-app",
        SEC23_COMPANY_SLUG: "dev-e2e-corp",
        SEC23_PROFILES: "crest",
        SEC23_MODELS: "gemini",
      },
    });
    expect(runRes.exitCode, runRes.stderr).toBe(0);
    expect(state.remainingCredits).toBe(creditsBefore);
    const dryJson = JSON.parse(readFileSync(join(repoDir, ".23security-artifacts", "dry-run-result.json"), "utf8")) as {
      dryRun: boolean;
      creditsConsumed: number;
      aiTokensSpent: number;
    };
    expect(dryJson.dryRun).toBe(true);
    expect(dryJson.creditsConsumed).toBe(0);
    expect(dryJson.aiTokensSpent).toBe(0);
  });

  it("verifies zero-credit --skip-if-no-credits guard and early fail-out credit release end-to-end", async () => {
    const { repoDir } = createFixtureRepo("credit-guards");

    // 1. 0 credits + --skip-if-no-credits exits 0 cleanly without calling any LLM
    state.remainingCredits = 0;
    const skipRes = await runNodeCli(RUNNER_CLI, ["attest", "--skip-if-no-credits"], {
      cwd: repoDir,
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        SEC23_LOCAL_DEV_API: `http://127.0.0.1:${platformPort}`,
        SEC23_E2E_DEV_MODEL: "true",
        SEC23_RUN_TOKEN: "23sec_rt_dev_staging_token",
        INPUT_REPOSITORY: "23step/e2e-fixture-app",
        INPUT_REPOSITORY_ID: "23step/e2e-fixture-app",
        SEC23_COMPANY_SLUG: "dev-e2e-corp",
        SEC23_PROFILES: "crest",
        SEC23_MODELS: "gemini",
        GEMINI_API_KEY: "unused-key-when-preflight-skips",
      },
    });
    expect(skipRes.exitCode, skipRes.stderr).toBe(0);
    expect(skipRes.stdout).toContain("Pre-flight skipped cleanly");

    // 2. Early fail-out after pre-flight credit hold automatically calls /preflight/release and returns credit
    state.remainingCredits = 2;
    const failRes = await runNodeCli(RUNNER_CLI, ["attest"], {
      cwd: repoDir,
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        SEC23_LOCAL_DEV_API: `http://127.0.0.1:${platformPort}`,
        SEC23_E2E_DEV_MODEL: "true",
        // Point to an intentionally invalid prover binary to force deterministic failure after preflight hold
        SEC23_ZKTLS_PROVER_BIN: "/nonexistent/23sec-zktls-prover-fail-e2e",
        SEC23_RUN_TOKEN: "23sec_rt_dev_staging_token",
        INPUT_REPOSITORY: "23step/e2e-fixture-app",
        INPUT_REPOSITORY_ID: "23step/e2e-fixture-app",
        SEC23_COMPANY_SLUG: "dev-e2e-corp",
        SEC23_PROFILES: "crest",
        SEC23_MODELS: "gemini",
        SEC23_SANDBOX: "false",
        GEMINI_API_KEY: "test-key-for-early-abort",
      },
    });
    expect(failRes.exitCode).not.toBe(0);
    expect(failRes.stderr).toContain("Early fail-out");
    expect(state.remainingCredits).toBe(2);
  });

  it("defers unauthenticated HTTPS origin git sink cleanly in read-only GitHub Actions and fails closed without SEC23_EVIDENCE_PUBLIC_KEY", async () => {
    const { repoDir } = createFixtureRepo("gh-readonly", {
      remoteUrl: "https://github.com/23Step/e2e-readonly-fixture.git",
    });

    // F-009: In CI, omitting SEC23_EVIDENCE_PUBLIC_KEY must fail closed (never bundle auto-generated private key in CI artifacts)
    const missingKeyRes = await runNodeCli(RUNNER_CLI, ["attest", "--dry-run"], {
      cwd: repoDir,
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        GITHUB_ACTIONS: "true",
        SEC23_LOCAL_DEV_API: `http://127.0.0.1:${platformPort}`,
        SEC23_RUN_TOKEN: "23sec_rt_dev_staging_token",
        INPUT_REPOSITORY: "23step/e2e-fixture-app",
        INPUT_REPOSITORY_ID: "23step/e2e-fixture-app",
        SEC23_COMPANY_SLUG: "dev-e2e-corp",
        SEC23_PROFILES: "crest",
        SEC23_MODELS: "gemini",
        SEC23_CAPTURE_EVIDENCE: "true",
        SEC23_EVIDENCE_SINKS: "artifact,git",
      },
    });
    expect(missingKeyRes.exitCode).not.toBe(0);
    expect(missingKeyRes.stderr).toContain("SEC23_EVIDENCE_PUBLIC_KEY");

    const keygenRes = await runNodeCli(VERIFY_CLI, ["keygen-evidence"], { cwd: repoDir, env: process.env });
    expect(keygenRes.exitCode, keygenRes.stderr).toBe(0);
    const { publicKeyB64url } = JSON.parse(keygenRes.stdout) as { publicKeyB64url: string };

    const runRes = await runNodeCli(RUNNER_CLI, ["attest", "--dry-run"], {
      cwd: repoDir,
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        GITHUB_ACTIONS: "true",
        SEC23_LOCAL_DEV_API: `http://127.0.0.1:${platformPort}`,
        SEC23_RUN_TOKEN: "23sec_rt_dev_staging_token",
        INPUT_REPOSITORY: "23step/e2e-fixture-app",
        INPUT_REPOSITORY_ID: "23step/e2e-fixture-app",
        SEC23_COMPANY_SLUG: "dev-e2e-corp",
        SEC23_PROFILES: "crest",
        SEC23_MODELS: "gemini",
        SEC23_CAPTURE_EVIDENCE: "true",
        SEC23_EVIDENCE_SINKS: "artifact,git",
        SEC23_EVIDENCE_PUBLIC_KEY: publicKeyB64url,
      },
    });
    expect(runRes.exitCode, runRes.stderr).toBe(0);
    expect(runRes.stdout).not.toContain("could not read Username");
    expect(runRes.stderr).not.toContain("could not read Username");
  });
});
