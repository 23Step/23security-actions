import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { spawn } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import type { ApprovedModelSpec } from "./models.js";
import type { TestingProfile } from "./profiles.js";
import {
  SNAPSHOT_END_MARKER,
  SNAPSHOT_START_MARKER,
  composePromptSnapshotBody,
  detectGitOriginRepository,
  type GitRepoSnapshot,
  type SnapshotCommitmentOpening,
} from "./git-snapshot.js";
import { SeverityCountsSchema } from "./scoring.js";

export const ZkTlsVerifierReceiptPayloadSchema = z
  .object({
    receiptVersion: z.literal("23sec.zktls-receipt.v1"),
    sessionId: z.string().min(4).max(128),
    companySlug: z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}$/),
    repository: z.string().min(1).max(240),
    commitSha: z.string().regex(/^[a-f0-9]{40}$/),
    treeSha: z.string().regex(/^[a-f0-9]{40}$/),
    modelId: z.enum([
      "gemini-neon-1-xhard",
      "opus-5.6-max",
      "astra-6.3-max",
      "gemini-neon xhard",
      "opus 5.6 max",
      "Astra 6.3 max",
    ]),
    scoreIdentifier: z.enum(["23Sec-V1.0-Gemini", "23Sec-V1.0-Opus", "23Sec-V1.0-Astra"]),
    provider: z.enum(["google", "anthropic", "astra"]),
    providerHost: z.string().min(3).max(128),
    providerPath: z.string().min(1).max(240),
    tlsVersion: z.enum(["TLSv1.3", "TLSv1.2"]),
    systemPromptSha256: z.string().regex(/^sha256:[a-f0-9]{64}$/),
    snapshotCommitment: z.string().regex(/^(?:blake3|sha256):[a-f0-9]{64}$/),
    snapshotByteLength: z.number().int().min(1),
    severityCounts: SeverityCountsSchema,
    domainCoverageScore: z.number().int().min(0).max(100),
    tokenUsage: z
      .object({
        inputTokens: z.number().int().min(0),
        outputTokens: z.number().int().min(0),
        totalTokens: z.number().int().min(0),
      })
      .strict(),
    verifiedAt: z.string().datetime(),
  })
  .strict();

export const SignedZkTlsReceiptSchema = z
  .object({
    payload: ZkTlsVerifierReceiptPayloadSchema,
    kid: z.string().min(2).max(80),
    macB64url: z.string().min(16).max(128),
  })
  .strict();

export type ZkTlsVerifierReceiptPayload = z.infer<typeof ZkTlsVerifierReceiptPayloadSchema>;
export type SignedZkTlsReceipt = z.infer<typeof SignedZkTlsReceiptSchema>;

export type ScmProvider = "github" | "gitlab" | "bitbucket" | "azure_devops" | "git";

export interface DetectedRunnerAuth {
  authKind: "github_oidc" | "gitlab_oidc" | "bitbucket_oidc" | "run_token";
  bearerToken: string;
  scmProvider: ScmProvider;
  repository: string;
  repositoryId: string;
  runnerEnvironment: string;
}

export function buildSystemPrompt(profiles: readonly TestingProfile[]): string {
  return profiles.map((p) => `[${p.id}@${p.version}] ${p.systemPrompt}`).join("\n\n");
}

export function computeSystemPromptSha256(profiles: readonly TestingProfile[]): string {
  const sys = buildSystemPrompt(profiles);
  return `sha256:${createHash("sha256").update(sys, "utf8").digest("hex")}`;
}

export function buildGitLockedAssessmentPrompt(params: {
  profiles: readonly TestingProfile[];
  snapshot: GitRepoSnapshot;
  sandboxTranscriptBody?: string;
}): string {
  const { profiles, snapshot, sandboxTranscriptBody } = params;
  const composedSnapshot = composePromptSnapshotBody(
    snapshot.snapshotPromptBody,
    sandboxTranscriptBody,
  );
  const sandboxNotice =
    sandboxTranscriptBody && sandboxTranscriptBody.trim().length > 0
      ? [
          "The redacted snapshot block below also contains offline sandbox scanner/test/PoC execution outputs delimited by <<<23SEC_TOOL_TRANSCRIPT_START>>> ... <<<23SEC_TOOL_TRANSCRIPT_END>>>. Use them to verify CVE reachability, eliminate false positives, and confirm real exploitability.",
        ]
      : [];
  return [
    "Execute an independent security evaluation using ONLY these methodology-aligned profiles:",
    ...profiles.map((p) => `- ${p.name} (${p.id}@${p.version}): ${p.assessmentPrompt}`),
    ...sandboxNotice,
    "",
    `Git Lock: commit=${snapshot.commitSha} tree=${snapshot.treeSha}`,
    `Repository read-only snapshot (${snapshot.filesAnalyzed} files, ${snapshot.totalBytesAnalyzed} bytes):`,
    `${SNAPSHOT_START_MARKER}${composedSnapshot}${SNAPSHOT_END_MARKER}`,
    "",
    "Return ONLY valid JSON matching this exact structure (no markdown fences or commentary):",
    '{"severityCounts":{"critical":0,"high":0,"medium":0,"low":0,"info":0},"domainCoverageScore":95,"privateFindings":[{"id":"F-001","severity":"critical|high|medium|low|info","domain":"Control Domain","title":"Short title","location":"path/to/file:line","description":"Concise security analysis","remediation":"Concrete remediation"}]}',
    "Ensure severityCounts counts match privateFindings accurately and domainCoverageScore is an integer from 0 to 100.",
  ].join("\n");
}

/**
 * Auto-detects authentication across every CI/SCM platform:
 * 1. GitHub Actions OIDC (`ACTIONS_ID_TOKEN_REQUEST_URL` / `ACTIONS_ID_TOKEN_REQUEST_TOKEN`)
 * 2. GitLab CI OIDC (`SEC23_OIDC_TOKEN` via `id_tokens:`)
 * 3. Scoped company run token (`SEC23_RUN_TOKEN`, works on Bitbucket, Azure DevOps, Jenkins, self-hosted Git, local CLI)
 */
export async function detectRunnerAuth(params: {
  env: Record<string, string | undefined>;
  workspaceDir: string;
  platformApiOrigin: string;
  fetchImpl?: typeof fetch;
}): Promise<DetectedRunnerAuth> {
  const { env, workspaceDir, platformApiOrigin } = params;
  const fetchFn = params.fetchImpl ?? fetch;

  // 1. GitHub Actions OIDC (zero-secret auth on github-hosted or self-hosted GitHub runners)
  if (env.ACTIONS_ID_TOKEN_REQUEST_URL && env.ACTIONS_ID_TOKEN_REQUEST_TOKEN) {
    const url = new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL);
    url.searchParams.set("audience", platformApiOrigin);
    const res = await fetchFn(url.toString(), {
      headers: { Authorization: `Bearer ${env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` },
    });
    if (!res.ok) {
      throw new Error(`Failed to mint GitHub OIDC token: HTTP ${res.status}`);
    }
    const data = (await res.json()) as { value?: string };
    if (!data.value) {
      throw new Error("GitHub OIDC endpoint returned an empty token.");
    }
    const repo = (env.GITHUB_REPOSITORY ?? "").trim().toLowerCase() || detectGitOriginRepository(workspaceDir).repository;
    return {
      authKind: "github_oidc",
      bearerToken: data.value,
      scmProvider: "github",
      repository: repo,
      repositoryId: (env.GITHUB_REPOSITORY_ID ?? env.INPUT_REPOSITORY_ID ?? repo).trim(),
      runnerEnvironment: env.RUNNER_ENVIRONMENT ?? "github-actions",
    };
  }

  // 2. GitLab CI OIDC (`id_tokens: SEC23_OIDC_TOKEN: aud: https://api.23security.io`)
  if (env.SEC23_OIDC_TOKEN?.trim()) {
    const projectPath = (env.CI_PROJECT_PATH ?? "").trim().toLowerCase();
    const serverHost = (env.CI_SERVER_HOST ?? "gitlab.com").trim().toLowerCase();
    const repository = projectPath
      ? `${serverHost}/${projectPath}`
      : detectGitOriginRepository(workspaceDir).repository;
    return {
      authKind: "gitlab_oidc",
      bearerToken: env.SEC23_OIDC_TOKEN.trim(),
      scmProvider: "gitlab",
      repository,
      repositoryId: (env.CI_PROJECT_ID ?? env.INPUT_REPOSITORY_ID ?? repository).trim(),
      runnerEnvironment: env.RUNNER_ENVIRONMENT ?? (env.GITLAB_CI === "true" ? "gitlab-ci" : "zktls-oss"),
    };
  }

  // 3. Bitbucket Pipelines OIDC (`oidc: true` -> `BITBUCKET_STEP_OIDC_TOKEN`, zero-secret cryptographic repo binding)
  if (env.BITBUCKET_STEP_OIDC_TOKEN?.trim()) {
    const detected = detectGitOriginRepository(workspaceDir);
    const fullName = (env.BITBUCKET_REPO_FULL_NAME ?? "").trim().toLowerCase();
    const repository = fullName
      ? `bitbucket.org/${fullName}`
      : (env.INPUT_REPOSITORY ?? "").trim().toLowerCase() || detected.repository;
    const rawUuid = (env.BITBUCKET_REPO_UUID ?? env.INPUT_REPOSITORY_ID ?? repository)
      .trim()
      .replace(/[{}]/g, "")
      .toLowerCase();
    return {
      authKind: "bitbucket_oidc",
      bearerToken: env.BITBUCKET_STEP_OIDC_TOKEN.trim(),
      scmProvider: "bitbucket",
      repository,
      repositoryId: rawUuid,
      runnerEnvironment: env.RUNNER_ENVIRONMENT ?? "bitbucket-pipelines",
    };
  }

  // 4. Universal Scoped Company Run Token (Azure DevOps, Jenkins, GitLab Self-Managed, GHES, self-hosted Git, local CLI)
  const runToken = (env.SEC23_RUN_TOKEN ?? env.INPUT_RUN_TOKEN ?? "").trim();
  if (runToken) {
    const detected = detectGitOriginRepository(workspaceDir);
    let scmProvider: ScmProvider = detected.scmProvider;
    let repository = (env.INPUT_REPOSITORY ?? "").trim().toLowerCase() || detected.repository;
    let repositoryId = (env.INPUT_REPOSITORY_ID ?? "").trim();

    if (env.BITBUCKET_REPO_FULL_NAME) {
      scmProvider = "bitbucket";
      repository = `bitbucket.org/${env.BITBUCKET_REPO_FULL_NAME.trim().toLowerCase()}`;
      repositoryId = repositoryId || (env.BITBUCKET_REPO_UUID ?? repository).replace(/[{}]/g, "");
    } else if (env.BUILD_REPOSITORY_ID || env.TF_BUILD) {
      scmProvider = "azure_devops";
      repository = repository || (env.BUILD_REPOSITORY_NAME ?? "azure-devops/repo").toLowerCase();
      repositoryId = repositoryId || (env.BUILD_REPOSITORY_ID ?? repository);
    } else if (env.GITLAB_CI === "true" && env.CI_PROJECT_PATH) {
      scmProvider = "gitlab";
      const host = (env.CI_SERVER_HOST ?? "gitlab.com").toLowerCase();
      repository = `${host}/${env.CI_PROJECT_PATH.toLowerCase()}`;
      repositoryId = repositoryId || (env.CI_PROJECT_ID ?? repository);
    } else if (env.GITHUB_REPOSITORY) {
      scmProvider = "github";
      repository = env.GITHUB_REPOSITORY.toLowerCase();
      repositoryId = repositoryId || (env.GITHUB_REPOSITORY_ID ?? repository);
    }

    if (!repositoryId) {
      repositoryId = repository;
    }

    const runnerEnvironment =
      env.RUNNER_ENVIRONMENT ??
      (env.BITBUCKET_BUILD_NUMBER
        ? "bitbucket-pipelines"
        : env.TF_BUILD
          ? "azure-pipelines"
          : env.GITLAB_CI === "true"
            ? "gitlab-ci"
            : env.GITHUB_ACTIONS === "true"
              ? "github-actions"
              : "zktls-oss");

    return {
      authKind: "run_token",
      bearerToken: runToken,
      scmProvider,
      repository,
      repositoryId,
      runnerEnvironment,
    };
  }

  throw new Error(
    "Missing 23Security authentication. Use GitHub Actions (`id-token: write`), GitLab CI (`id_tokens: SEC23_OIDC_TOKEN`), or set `SEC23_RUN_TOKEN` from your 23Security Portal.",
  );
}

export function resolveZkTlsProverBinary(env: Record<string, string | undefined>): string {
  const explicit = env.SEC23_ZKTLS_PROVER_BIN?.trim();
  if (explicit) {
    return explicit;
  }
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(here, "../zktls/target/release/23sec-zktls-prover"),
    resolve(here, "../../zktls/target/release/23sec-zktls-prover"),
    resolve(here, "../bin/23sec-zktls-prover"),
    join("/usr/local/bin", "23sec-zktls-prover"),
  ];
  for (const cand of candidates) {
    if (existsSync(cand)) return cand;
  }
  return "23sec-zktls-prover";
}

export interface ZkTlsProverInvocationInput {
  verifierWsUrl: string;
  sessionTicket: string;
  model: ApprovedModelSpec;
  apiKey: string;
  extraHeaders: Array<[string, string]>;
  requestBody: string;
  commitSha: string;
  treeSha: string;
  providerPort?: number;
  customRootCaPem?: string;
  tlsVersion?: "1.3" | "1.2";
}

export interface ZkTlsProverInvocationResult {
  receipt: SignedZkTlsReceipt;
  opening: SnapshotCommitmentOpening;
  httpStatus: number;
  responseContentType: string;
  responseBody: string;
}

/**
 * Invokes the open-source Rust `23sec-zktls-prover` binary via stdin/stdout JSON.
 * BYOK API keys and source code stay exclusively in memory/stdin and TLS 1.3 ciphertext.
 */
export async function invokeZkTlsProverBinary(
  proverBin: string,
  input: ZkTlsProverInvocationInput,
): Promise<ZkTlsProverInvocationResult> {
  const endpoint = new URL(input.model.pinnedApiPath, input.model.pinnedEndpointOrigin);
  if (endpoint.origin !== input.model.pinnedEndpointOrigin || endpoint.protocol !== "https:") {
    throw new Error(`Anti-tampering violation: non-pinned LLM endpoint "${endpoint.toString()}".`);
  }

  let apiKeyHeaderName: string;
  let apiKeyHeaderValue: string;
  if (input.model.provider === "google") {
    apiKeyHeaderName = "x-goog-api-key";
    apiKeyHeaderValue = input.apiKey.trim();
  } else if (input.model.provider === "anthropic") {
    apiKeyHeaderName = "x-api-key";
    apiKeyHeaderValue = input.apiKey.trim();
  } else {
    apiKeyHeaderName = "Authorization";
    apiKeyHeaderValue = `Bearer ${input.apiKey.trim()}`;
  }

  const stdinPayload = JSON.stringify({
    verifierWsUrl: input.verifierWsUrl,
    sessionTicket: input.sessionTicket,
    provider: input.model.provider,
    providerHost: endpoint.hostname,
    ...(input.providerPort ? { providerPort: input.providerPort } : {}),
    providerPath: endpoint.pathname + endpoint.search,
    modelId: input.model.modelId,
    scoreIdentifier: input.model.scoreIdentifier,
    apiKeyHeaderName,
    apiKeyHeaderValue,
    extraHeaders: input.extraHeaders,
    requestBody: input.requestBody,
    commitSha: input.commitSha,
    treeSha: input.treeSha,
    ...(input.customRootCaPem ? { customRootCaPem: input.customRootCaPem } : {}),
    tlsVersion: input.tlsVersion ?? "1.3",
  });

  return new Promise<ZkTlsProverInvocationResult>((resolvePromise, rejectPromise) => {
    const child = spawn(proverBin, [], {
      stdio: ["pipe", "pipe", "pipe"],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];

    child.stdout.on("data", (chunk: Buffer) => stdoutChunks.push(chunk));
    child.stderr.on("data", (chunk: Buffer) => stderrChunks.push(chunk));
    child.on("error", (err) => {
      rejectPromise(
        new Error(
          `Failed to execute 23sec-zktls-prover binary ("${proverBin}"): ${err.message}. Build it in zktls/ or set SEC23_ZKTLS_PROVER_BIN.`,
        ),
      );
    });

    child.on("close", (code) => {
      const stdout = Buffer.concat(stdoutChunks).toString("utf8").trim();
      const stderr = Buffer.concat(stderrChunks).toString("utf8").trim();
      if (code !== 0) {
        rejectPromise(new Error(`23sec-zktls-prover exited with code ${code}: ${stderr || stdout}`));
        return;
      }
      try {
        const parsed = JSON.parse(stdout) as ZkTlsProverInvocationResult;
        SignedZkTlsReceiptSchema.parse(parsed.receipt);
        resolvePromise(parsed);
      } catch (err) {
        rejectPromise(
          new Error(
            `Invalid JSON output from 23sec-zktls-prover: ${err instanceof Error ? err.message : String(err)}`,
          ),
        );
      }
    });

    child.stdin.write(stdinPayload);
    child.stdin.end();
  });
}
