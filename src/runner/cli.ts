#!/usr/bin/env node
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  DEFAULT_MODELS_INPUT,
  assertUntamperedRunnerEnvironment,
  getApprovedModelSpec,
  resolveModelInputs,
  resolveRuntimeModelSpec,
} from "../models.js";
import { computePromptDigest, getTestingProfile } from "../profiles.js";
import { readGitTreeReadOnly } from "../git-snapshot.js";
import {
  readOptionalCompanyProfile,
  readOptionalRepoRunnerConfig,
  validateSanitizedRunPayload,
} from "../sanitizer.js";
import { runIsolatedSandboxChecksAsync } from "../sandbox.js";
import { proposeLlmSandboxChecks } from "../sandbox-planner.js";
import {
  type EvidenceSinkKind,
  buildSanitizedEvidenceVaultMetadata,
  collectComplianceEvidence,
  sealEvidenceVault,
} from "../evidence.js";
import { deliverEvidenceVaultToSinks } from "../evidence-sink.js";
import {
  formatGitHubOutputLine,
  validateGitHubOutputRunId,
  validateGitHubOutputStatus,
} from "../security-utils.js";
import { computeSystemPromptSha256, detectRunnerAuth } from "../zktls.js";
import {
  DryRunNoOpEvaluator,
  ZkTlsProverEvaluator,
  executeAttestationRun,
  releasePlatformCreditReservation,
  runPlatformPreflightCheck,
} from "./engine.js";

function appendStepSummary(env: Record<string, string | undefined>, lines: string[]): void {
  if (env.GITHUB_STEP_SUMMARY) {
    writeFileSync(env.GITHUB_STEP_SUMMARY, `${lines.join("\n")}\n`, { flag: "a" });
  }
}

function appendGitHubOutput(env: Record<string, string | undefined>, key: string, value: string): void {
  if (env.GITHUB_OUTPUT) {
    writeFileSync(env.GITHUB_OUTPUT, formatGitHubOutputLine(key, value), { flag: "a" });
  }
}

function parseCliArgs(argv: string[]): Record<string, string | boolean> {
  const out: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i]!;
    if (!token.startsWith("--")) continue;
    const key = token.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith("--")) {
      out[key] = true;
    } else {
      out[key] = next;
      i += 1;
    }
  }
  return out;
}

function parseBoolFlag(cliVal: string | boolean | undefined, envVal: string | undefined, defaultValue: boolean): boolean {
  if (typeof cliVal === "boolean") return cliVal;
  if (typeof cliVal === "string") return cliVal.trim().toLowerCase() === "true" || cliVal.trim() === "1";
  if (typeof envVal === "string" && envVal.trim().length > 0) {
    return envVal.trim().toLowerCase() === "true" || envVal.trim() === "1";
  }
  return defaultValue;
}

function parseEvidenceSinks(raw: string | undefined): EvidenceSinkKind[] {
  if (!raw) return [];
  const valid = new Set<EvidenceSinkKind>(["artifact", "git", "s3", "r2", "gcs"]);
  return raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s): s is EvidenceSinkKind => valid.has(s as EvidenceSinkKind));
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.includes("--help") || argv.includes("-h")) {
    console.log(
      [
        "Usage: 23sec-runner [attest] [options]",
        "",
        "Universal zero-code-access zkTLS + Git-lock attestation runner for GitHub, GitLab, Bitbucket, Azure DevOps, and self-hosted Git.",
        "",
        "Options (also configurable via INPUT_* / SEC23_* env vars):",
        "  --company <slug>              Registered 23Security company slug",
        "  --profiles <csv>              Comma-separated methodology profiles (default: crest)",
        "  --models <csv>                Comma-separated V1.0 brand selectors (gemini, opus, astra) or '*' (default: gemini,opus,astra)",
        "  --repo-dir <path>             Git workspace path (default: GITHUB_WORKSPACE / CI_PROJECT_DIR / cwd)",
        "  --commit-ref <ref>            Git commit/ref to snapshot from object storage (default: HEAD)",
        "  --artifact-dir <dir>          Local directory for private reports, openings & vaults (default: .23security-artifacts)",
        "  --sandbox <true|false>        Run profile-scoped offline scanners/tests inside secretless sandbox (default: true)",
        "  --repo-test-cmd <cmd>         Optional allowlisted repo test command when a profile enables repo-tests",
        "  --evidence <true|false>       Capture crypto-sealed SOC 2 / ISO 27001 SDLC & Access evidence screenshots",
        "  --seal-audit-artifacts <bool> Seal private compliance report, SARIF & zkTLS openings inside .23sec-vault.enc",
        "  --evidence-sinks <csv>        Sinks: artifact, git, s3, r2, gcs (default: artifact)",
        "  --evidence-git-branch <name>  Orphan Git branch for sealed vaults (default: 23sec-evidence)",
        "  --evidence-git-remote <url>   Optional remote/dedicated compliance repo URL for Git evidence sink",
        "  --evidence-bucket-url <url>   Object storage bucket URL (s3://..., r2://..., gs://..., or https://...)",
        "  --evidence-s3-endpoint <url>  Custom S3/R2 HTTPS endpoint (required for Cloudflare R2)",
        "  --evidence-s3-region <region> S3/R2 region (default: us-east-1 for S3, auto for R2/GCS)",
        "  --evidence-public-key <b64>   Post-quantum ML-KEM-768 public key (auto-generates per-run key if omitted)",
        "  --auto-publish                Publish immediately without manual portal review",
        "  --skip-if-no-credits          Exit 0 cleanly during pre-flight if 0 credits remain",
        "  --dry-run                     Verify CI auth, repo binding, Git snapshot & Portal delivery without AI/zkTLS/credits",
      ].join("\n"),
    );
    return;
  }

  const cli = parseCliArgs(argv);
  const env = process.env;

  const companySlug = String(cli.company ?? env.INPUT_COMPANY_SLUG ?? env.SEC23_COMPANY_SLUG ?? "").trim();
  if (!companySlug) {
    throw new Error("Missing company slug (--company or INPUT_COMPANY_SLUG / SEC23_COMPANY_SLUG).");
  }

  const skipIfNoCredits = parseBoolFlag(
    cli["skip-if-no-credits"],
    env.INPUT_SKIP_IF_NO_CREDITS ?? env.SEC23_SKIP_IF_NO_CREDITS,
    false,
  );
  const autoPublish = parseBoolFlag(
    cli["auto-publish"],
    env.INPUT_AUTO_PUBLISH ?? env.SEC23_AUTO_PUBLISH,
    false,
  );
  const dryRun = parseBoolFlag(
    cli["dry-run"] ?? cli.dry_run,
    env.INPUT_DRY_RUN ?? env.SEC23_DRY_RUN,
    false,
  );
  const artifactDir = String(
    cli["artifact-dir"] ?? env.INPUT_ARTIFACT_DIR ?? env.SEC23_ARTIFACT_DIR ?? ".23security-artifacts",
  ).trim();
  const workspace = String(
    cli["repo-dir"] ??
      env.GITHUB_WORKSPACE ??
      env.CI_PROJECT_DIR ??
      env.BITBUCKET_CLONE_DIR ??
      env.BUILD_SOURCESDIRECTORY ??
      process.cwd(),
  );
  const commitRef = String(cli["commit-ref"] ?? env.INPUT_COMMIT_REF ?? "HEAD").trim();

  // Pinned official platform origin (only overridable in explicit local testing when SEC23_LOCAL_DEV_API is loopback)
  let platformApiOrigin = "https://api.23security.io";
  let isLocalDevLoopback = false;
  if (env.SEC23_LOCAL_DEV_API) {
    const parsedDev = new URL(env.SEC23_LOCAL_DEV_API);
    if (parsedDev.hostname === "127.0.0.1" || parsedDev.hostname === "localhost") {
      platformApiOrigin = parsedDev.origin;
      isLocalDevLoopback = true;
    } else {
      throw new Error("Anti-tampering violation: SEC23_LOCAL_DEV_API may only point to localhost/127.0.0.1.");
    }
  }

  // Always block TLS disablement & custom LLM base URL / proxy overrides across every platform
  assertUntamperedRunnerEnvironment({ env, mode: "zktls" });

  const profileIds = String(cli.profiles ?? env.INPUT_PROFILES ?? env.SEC23_PROFILES ?? "crest")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (profileIds.length === 0) {
    throw new Error("At least one testing profile must be selected.");
  }
  const profiles = profileIds.map((id) => getTestingProfile(id));
  const profileDigests = profiles.map((p) => computePromptDigest(p));
  const systemPromptSha256 = computeSystemPromptSha256(profiles);

  const modelIds = resolveModelInputs(
    String(cli.models ?? env.INPUT_MODELS ?? env.SEC23_MODELS ?? DEFAULT_MODELS_INPUT),
  );

  for (const m of modelIds) {
    const spec = getApprovedModelSpec(m);
    if (!dryRun && !(env[spec.apiKeyEnvVar] ?? "").trim()) {
      throw new Error(
        `Missing BYOK API key secret "${spec.apiKeyEnvVar}" for approved model "${spec.modelId}".`,
      );
    }
  }

  // Step 1: Read committed Git tree snapshot strictly from Git object storage (commitSha + treeSha)
  const snapshot = readGitTreeReadOnly({ rootDir: workspace, commitRef });
  const companyProfile = readOptionalCompanyProfile(workspace);
  const runnerConfig = readOptionalRepoRunnerConfig(workspace);

  const sandboxEnabled = parseBoolFlag(
    cli.sandbox,
    env.INPUT_SANDBOX ?? env.SEC23_SANDBOX,
    runnerConfig?.sandbox?.enabled ?? true,
  );
  const repoTestCommand = String(
    cli["repo-test-cmd"] ??
      env.INPUT_REPO_TEST_COMMAND ??
      env.SEC23_REPO_TEST_COMMAND ??
      runnerConfig?.sandbox?.testCommand ??
      "",
  ).trim() || undefined;
  const vulnDbDir = String(
    env.SEC23_VULN_DB_DIR ?? runnerConfig?.sandbox?.vulnDbDir ?? "/opt/23sec-vuln-db",
  ).trim();

  const evidenceEnabled = parseBoolFlag(
    cli.evidence,
    env.INPUT_CAPTURE_EVIDENCE ?? env.SEC23_CAPTURE_EVIDENCE,
    runnerConfig?.evidence?.enabled ?? false,
  );
  const sealAuditArtifacts = parseBoolFlag(
    cli["seal-audit-artifacts"],
    env.INPUT_SEAL_AUDIT_ARTIFACTS ?? env.SEC23_SEAL_AUDIT_ARTIFACTS,
    runnerConfig?.evidence?.sealAuditArtifacts ?? evidenceEnabled,
  );
  const vaultEnabled = evidenceEnabled || sealAuditArtifacts;
  const evidenceGitToken = String(env.SEC23_EVIDENCE_GIT_TOKEN ?? "").trim() || undefined;
  const configuredSinks = parseEvidenceSinks(
    String(cli["evidence-sinks"] ?? env.INPUT_EVIDENCE_SINKS ?? env.SEC23_EVIDENCE_SINKS ?? ""),
  );
  const evidenceSinks: EvidenceSinkKind[] =
    configuredSinks.length > 0
      ? configuredSinks
      : (runnerConfig?.evidence?.sinks ?? ["artifact"]);
  // Never source credential-bearing remote URLs/endpoints from untrusted repository configuration files (.23security.json)
  const evidenceBucketUrl = String(
    cli["evidence-bucket-url"] ??
      env.INPUT_EVIDENCE_BUCKET_URL ??
      env.SEC23_EVIDENCE_BUCKET_URL ??
      "",
  ).trim() || undefined;
  const evidenceS3Endpoint = String(
    cli["evidence-s3-endpoint"] ??
      env.INPUT_EVIDENCE_S3_ENDPOINT ??
      env.SEC23_EVIDENCE_S3_ENDPOINT ??
      "",
  ).trim() || undefined;
  const evidenceS3Region = String(
    cli["evidence-s3-region"] ??
      env.INPUT_EVIDENCE_S3_REGION ??
      env.SEC23_EVIDENCE_S3_REGION ??
      runnerConfig?.evidence?.s3Region ??
      "",
  ).trim() || undefined;
  const evidenceGitBranch = String(
    cli["evidence-git-branch"] ??
      env.INPUT_EVIDENCE_GIT_BRANCH ??
      env.SEC23_EVIDENCE_GIT_BRANCH ??
      runnerConfig?.evidence?.gitBranch ??
      "23sec-evidence",
  ).trim();
  const evidenceGitRemote = String(
    cli["evidence-git-remote"] ??
      env.INPUT_EVIDENCE_GIT_REMOTE ??
      env.SEC23_EVIDENCE_GIT_REMOTE ??
      "",
  ).trim() || undefined;
  const evidencePublicKey = String(
    cli["evidence-public-key"] ?? env.INPUT_EVIDENCE_PUBLIC_KEY ?? env.SEC23_EVIDENCE_PUBLIC_KEY ?? "",
  ).trim() || undefined;
  const evidencePassphrase = String(env.SEC23_EVIDENCE_PASSPHRASE ?? "").trim() || undefined;

  // Step 2: Auto-detect CI auth (GitHub OIDC, GitLab OIDC, Bitbucket OIDC, or SEC23_RUN_TOKEN) & run Pre-Flight
  const preflightAuth = await detectRunnerAuth({
    env,
    workspaceDir: workspace,
    platformApiOrigin,
  });

  const preflight = await runPlatformPreflightCheck({
    platformApiOrigin,
    oidcToken: preflightAuth.bearerToken,
    companySlug,
    repositoryId: preflightAuth.repositoryId,
    repository: preflightAuth.repository,
    scmProvider: preflightAuth.scmProvider,
    commitSha: snapshot.commitSha,
    treeSha: snapshot.treeSha,
    models: modelIds,
    profileDigests,
    systemPromptSha256,
    ...(dryRun ? { dryRun: true } : {}),
  });

  if (!preflight.ready) {
    const repoLabel = preflight.repository ?? preflightAuth.repository;
    const portalUrl = `https://23security.io/portal/${encodeURIComponent(companySlug)}`;
    const summaryLines = [
      "## 23Security Pre-Flight Halted — No Run Credits Available",
      "",
      `- **Company:** \`${companySlug}\``,
      `- **Repository:** \`${repoLabel}\` (${preflightAuth.scmProvider})`,
      `- **Commit / Tree:** \`${snapshot.commitSha.slice(0, 10)}\` / \`${snapshot.treeSha.slice(0, 10)}\``,
      `- **Remaining Company Credits:** \`0\``,
      `- **BYOK LLM Tokens Spent:** \`0\` (aborted cleanly before calling any model provider)`,
      `- **Reason:** ${preflight.error ?? "No unused run credits found for this company."}`,
      "",
      `Fund credits or configure a subscription / auto-top-up in your [23Security Portal](${portalUrl}).`,
    ];
    appendStepSummary(env, summaryLines);

    if (skipIfNoCredits) {
      console.log(
        `[23Security] Pre-flight skipped cleanly (0 credits remaining for ${companySlug} / ${repoLabel}; skip_if_no_credits=true). Zero BYOK LLM tokens were spent.`,
      );
      return;
    }

    throw new Error(
      `23Security pre-flight aborted before LLM execution (0 credits remaining; zero BYOK tokens spent): ${preflight.error ?? "No unused run credit found."}`,
    );
  }

  if (!dryRun && (!preflight.verifierWsUrl || !preflight.sessionTickets)) {
    throw new Error(
      "23Security pre-flight did not return zkTLS verifier session tickets. Ensure your platform deployment supports unified zkTLS attestations.",
    );
  }

  console.log(
    dryRun
      ? `[23Security] Dry-run pre-flight passed (${preflightAuth.authKind} / ${preflightAuth.scmProvider}) for ${companySlug} (${preflight.repository ?? preflightAuth.repository}) — commit=${snapshot.commitSha.slice(0, 10)} tree=${snapshot.treeSha.slice(0, 10)} — AI evaluation & zkTLS skipped (0 BYOK tokens, 0 credits).`
      : `[23Security] Pre-flight passed (${preflightAuth.authKind} / ${preflightAuth.scmProvider}) for ${companySlug} (${preflight.repository ?? preflightAuth.repository}) — commit=${snapshot.commitSha.slice(0, 10)} tree=${snapshot.treeSha.slice(0, 10)} — ${preflight.remainingCredits} credit(s) available${preflight.reservationId ? ` (credit hold: ${preflight.reservationId})` : ""}.`,
  );

  let submittedSuccessfully = false;
  try {
    // Step 3A: Execute 2-phase profile-scoped offline sandbox checks (secretless, immutable treeSha)
    // Phase 1A-C: Tier 1 offline scanners (gitleaks/trivy), secretless dependency hydration, Tier 3 repo tests, static PoCs
    // Phase 1D: LLM-proposed targeted read-only verification commands & Node/TS security probe scripts
    const plannerModelSpec = !dryRun && modelIds.length > 0 ? resolveRuntimeModelSpec(modelIds[0]!, env) : undefined;
    const plannerApiKey = plannerModelSpec ? (env[plannerModelSpec.apiKeyEnvVar] ?? "").trim() : "";
    const sandboxOut =
      !dryRun && sandboxEnabled
        ? await runIsolatedSandboxChecksAsync({
            repoDir: workspace,
            commitSha: snapshot.commitSha,
            treeSha: snapshot.treeSha,
            profiles,
            enabled: true,
            repoTestCommand,
            pocCommands: runnerConfig?.sandbox?.pocCommands,
            vulnDbDir,
            llmPlanner:
              plannerModelSpec && plannerApiKey
                ? async ({ baselineResults, hasNodeModules }) =>
                    proposeLlmSandboxChecks({
                      model: plannerModelSpec,
                      apiKey: plannerApiKey,
                      profiles,
                      snapshot,
                      baselineResults,
                      hasNodeModules,
                    })
                : undefined,
          })
        : undefined;

    if (sandboxOut) {
      if (sandboxOut.dependencyHydration?.method) {
        console.log(
          `[23Security] Sandbox dependency hydration (${sandboxOut.dependencyHydration.method}): ${sandboxOut.dependencyHydration.hydrated ? "ok" : "skipped"}${sandboxOut.dependencyHydration.durationMs !== undefined ? ` (${sandboxOut.dependencyHydration.durationMs}ms)` : ""}${sandboxOut.dependencyHydration.warning ? ` — ${sandboxOut.dependencyHydration.warning}` : ""}`,
        );
      }
      if (sandboxOut.results.length > 0) {
        console.log(
          `[23Security] Sandbox executed ${sandboxOut.results.length} check(s) [${sandboxOut.metadata.capabilitiesExecuted.join(",")}] — tools=${sandboxOut.metadata.toolsExecuted.join(",")} testsPassed=${sandboxOut.metadata.testsPassed} testsFailed=${sandboxOut.metadata.testsFailed}${sandboxOut.metadata.toolTranscriptCommitment ? ` commitment=${sandboxOut.metadata.toolTranscriptCommitment.slice(0, 23)}...` : ""}`,
        );
        for (const r of sandboxOut.results) {
          console.log(
            `[23Security]   • [${r.tier}] ${r.tool}: ${r.command} -> exit=${r.exitCode} (${r.durationMs}ms)`,
          );
        }
      } else {
        console.warn(
          `[23Security] Sandbox enabled, but 0 checks executed (${sandboxOut.skippedNotices.map((n) => `${n.tool}: ${n.reason}`).join("; ") || "no capabilities matched"}).`,
        );
      }
      for (const notice of sandboxOut.skippedNotices) {
        console.log(`[23Security]   (sandbox notice) [${notice.tier}] ${notice.tool}: ${notice.reason}`);
      }
    }

    // Step 3B: Execute independent Proxy-Mode TLS 1.3 zkTLS multi-model BYOK evaluation (fails fast on score inconsistency)
    const {
      sanitizedPayload: rawSanitizedPayload,
      zktlsReceipts,
      snapshotOpenings,
      privateComplianceReportMarkdown,
      privateComplianceReportSarif,
    } = await executeAttestationRun({
      companySlug,
      repositoryId: preflightAuth.repositoryId,
      repository: preflight.repository ?? preflightAuth.repository,
      scmProvider: preflightAuth.scmProvider,
      commitSha: snapshot.commitSha,
      treeSha: snapshot.treeSha,
      profileIds,
      modelIds,
      snapshot,
      env,
      mode: "zktls",
      dryRun,
      reservationId: preflight.reservationId,
      sandboxMetadata: sandboxOut?.metadata,
      sandboxTranscriptBody: sandboxOut?.transcriptBody || undefined,
      sandboxOutput: sandboxOut,
      verifierWsUrl: dryRun ? undefined : preflight.verifierWsUrl,
      sessionTickets: dryRun ? undefined : preflight.sessionTickets,
      evaluator: dryRun ? new DryRunNoOpEvaluator() : new ZkTlsProverEvaluator({ env }),
    });

    // Persist confidential vulnerability reports & private TLSNotary commitment openings STRICTLY locally
    mkdirSync(artifactDir, { recursive: true });
    writeFileSync(join(artifactDir, "compliance-report.md"), privateComplianceReportMarkdown, "utf8");
    writeFileSync(join(artifactDir, "23sec-findings.sarif"), privateComplianceReportSarif, "utf8");
    const extraVaultFiles: Array<{ path: string; contentType: string; content: string }> = [];
    if (sealAuditArtifacts) {
      extraVaultFiles.push(
        {
          path: "audit-artifacts/compliance-report.md",
          contentType: "text/markdown",
          content: privateComplianceReportMarkdown,
        },
        {
          path: "audit-artifacts/23sec-findings.sarif",
          contentType: "application/sarif+json",
          content: privateComplianceReportSarif,
        },
      );
    }
    for (const opening of snapshotOpenings) {
      const safeName = opening.scoreIdentifier.replace(/[^a-zA-Z0-9._-]/g, "_");
      const openingJson = `${JSON.stringify(opening, null, 2)}\n`;
      writeFileSync(join(artifactDir, `snapshot-opening-${safeName}.json`), openingJson, "utf8");
      if (sealAuditArtifacts) {
        extraVaultFiles.push({
          path: `audit-artifacts/snapshot-opening-${safeName}.json`,
          contentType: "application/json",
          content: openingJson,
        });
      }
    }
    if (sandboxOut?.opening && sandboxOut.transcriptBody) {
      const openingJson = `${JSON.stringify(sandboxOut.opening, null, 2)}\n`;
      writeFileSync(join(artifactDir, "sandbox-transcript.txt"), sandboxOut.transcriptBody, "utf8");
      writeFileSync(join(artifactDir, "transcript-opening.json"), openingJson, "utf8");
      if (sealAuditArtifacts) {
        extraVaultFiles.push(
          {
            path: "audit-artifacts/sandbox-transcript.txt",
            contentType: "text/plain",
            content: sandboxOut.transcriptBody,
          },
          {
            path: "audit-artifacts/transcript-opening.json",
            contentType: "application/json",
            content: openingJson,
          },
        );
      }
    }

    // Step 3C: Optional crypto-sealed SOC 2 / ISO 27001 evidence screenshots and/or encrypted audit-artifact vault
    let evidenceVaultMeta;
    let evidenceDeliveries: Array<{ sink: string; ok: boolean; deferred?: boolean; location: string; error?: string }> = [];
    if (vaultEnabled) {
      const isCiEnv = env.GITHUB_ACTIONS === "true" || env.CI === "true";
      if (isCiEnv && !evidencePublicKey && !evidencePassphrase) {
        throw new Error(
          "Missing SEC23_EVIDENCE_PUBLIC_KEY in CI: refusing to auto-generate a private ML-KEM-768 decryption key inside CI artifacts alongside the encrypted vault. Generate a keypair offline (`23sec-verify keygen-evidence --out ./evidence-key.jwk`) and set SEC23_EVIDENCE_PUBLIC_KEY.",
        );
      }
      const evidencePayload = await collectComplianceEvidence({
        companySlug,
        repository: preflight.repository ?? preflightAuth.repository,
        scmProvider: preflightAuth.scmProvider,
        repoDir: workspace,
        commitSha: snapshot.commitSha,
        treeSha: snapshot.treeSha,
        profiles: profileIds,
        includeControlScreenshots: evidenceEnabled,
        extraFiles: extraVaultFiles,
        env,
      });
      const sealed = sealEvidenceVault(evidencePayload, {
        publicKeyB64url: evidencePublicKey,
        passphrase: evidencePassphrase,
      });
      // Dry runs keep vault delivery strictly local (zero remote Git branch or cloud bucket side effects)
      const effectiveSinks: EvidenceSinkKind[] = dryRun ? ["artifact"] : evidenceSinks;
      evidenceDeliveries = await deliverEvidenceVaultToSinks({
        envelope: sealed.envelope,
        generatedKeyPair: sealed.generatedKeyPair,
        runTag: `${snapshot.commitSha.slice(0, 12)}-${Date.now()}`,
        config: {
          sinks: effectiveSinks,
          artifactDir,
          repoDir: workspace,
          gitBranch: evidenceGitBranch,
          gitRemote: evidenceGitRemote,
          gitToken: evidenceGitToken,
          deferGitPushWhenUnauthenticated: env.GITHUB_ACTIONS === "true",
          isCi: isCiEnv,
          allowLoopbackHttp: isLocalDevLoopback,
          bucketUrl: evidenceBucketUrl,
          s3Endpoint: evidenceS3Endpoint,
          s3Region: evidenceS3Region,
          bucketPrefix: runnerConfig?.evidence?.bucketPrefix,
          accessKeyId: env.SEC23_EVIDENCE_ACCESS_KEY_ID ?? env.AWS_ACCESS_KEY_ID,
          secretAccessKey: env.SEC23_EVIDENCE_SECRET_ACCESS_KEY ?? env.AWS_SECRET_ACCESS_KEY,
          sessionToken: env.SEC23_EVIDENCE_SESSION_TOKEN ?? env.AWS_SESSION_TOKEN,
          gcsBearerToken: env.SEC23_EVIDENCE_GCS_TOKEN ?? env.GOOGLE_OAUTH_ACCESS_TOKEN,
          objectLockMode: runnerConfig?.evidence?.objectLockMode,
          objectLockDays: runnerConfig?.evidence?.objectLockDays,
        },
      });
      const okSinks = evidenceDeliveries
        .filter((d) => d.ok && !d.deferred)
        .map((d) => d.sink as EvidenceSinkKind);
      evidenceVaultMeta = buildSanitizedEvidenceVaultMetadata(
        sealed.envelope,
        okSinks.length > 0 ? okSinks : ["artifact"],
      );
    }

    const sanitizedPayload = evidenceVaultMeta
      ? validateSanitizedRunPayload({ ...rawSanitizedPayload, evidenceVault: evidenceVaultMeta })
      : rawSanitizedPayload;

    // Step 4: Refresh short-lived OIDC token if running on GitHub Actions (avoids 5-min TTL expiry)
    const submitAuth =
      preflightAuth.authKind === "github_oidc"
        ? await detectRunnerAuth({ env, workspaceDir: workspace, platformApiOrigin })
        : preflightAuth;

    const submitResponse = await fetch(`${platformApiOrigin}/api/v1/attestations/submit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${submitAuth.bearerToken}`,
      },
      body: JSON.stringify({
        sanitizedPayload,
        ...(dryRun ? { dryRun: true } : { zktlsReceipts }),
        ...(preflight.reservationId ? { reservationId: preflight.reservationId } : {}),
        autoPublish: dryRun ? false : autoPublish,
        ...(companyProfile ? { companyProfile } : {}),
      }),
    });

    if (!submitResponse.ok) {
      const errText = await submitResponse.text();
      throw new Error(`23Security attestation submission rejected (HTTP ${submitResponse.status}): ${errText}`);
    }

    submittedSuccessfully = true;

    const result = (await submitResponse.json()) as {
      runId: string;
      status: "pending_approval" | "published" | "dry_run";
      dryRun?: boolean;
      portalUrl?: string;
      remainingCredits?: number;
      autoTopUpRefilled?: number;
      scores: Array<{ scoreIdentifier: string; score: number; grade: string; dryRun?: boolean }>;
      signedBundles?: unknown[];
    };

    if (dryRun) {
      writeFileSync(
        join(artifactDir, "dry-run-result.json"),
        `${JSON.stringify(
          {
            dryRun: true,
            runId: result.runId,
            status: result.status,
            companySlug,
            repository: preflight.repository ?? preflightAuth.repository,
            scmProvider: preflightAuth.scmProvider,
            commitSha: snapshot.commitSha,
            treeSha: snapshot.treeSha,
            filesAnalyzed: snapshot.filesAnalyzed,
            totalBytesAnalyzed: snapshot.totalBytesAnalyzed,
            models: modelIds,
            profiles: profileIds,
            creditsConsumed: 0,
            aiTokensSpent: 0,
            publishable: false,
          },
          null,
          2,
        )}\n`,
        "utf8",
      );
    } else if (Array.isArray(result.signedBundles) && result.signedBundles.length > 0) {
      writeFileSync(
        join(artifactDir, "attestation.json"),
        `${JSON.stringify({ runId: result.runId, bundles: result.signedBundles }, null, 2)}\n`,
        "utf8",
      );
    }

    appendGitHubOutput(env, "run_id", validateGitHubOutputRunId(result.runId));
    appendGitHubOutput(env, "status", validateGitHubOutputStatus(result.status));

    const portalUrl = result.portalUrl ?? `https://23security.io/portal/${encodeURIComponent(companySlug)}`;
    const summaryLines = dryRun
      ? [
          "## 23Security Dry-Run Pipeline Verification Submitted",
          "",
          `- **Run ID:** \`${result.runId}\``,
          `- **Status:** \`${result.status}\` _(Dry Run — Portal Runs list only, never publishable publicly)_`,
          `- **SCM / Repository:** \`${preflightAuth.scmProvider}\` · \`${preflight.repository ?? preflightAuth.repository}\``,
          `- **Git Commit / Tree:** \`${snapshot.commitSha.slice(0, 12)}\` / \`${snapshot.treeSha.slice(0, 12)}\` (${snapshot.filesAnalyzed} files, ${snapshot.totalBytesAnalyzed} bytes)`,
          `- **AI Evaluation & zkTLS:** Skipped (\`dry_run: true\`, 0 BYOK tokens spent, no API keys required)`,
          `- **Credits Consumed:** \`0\` (free dry run)`,
          `- **Private Artifacts:** \`compliance-report.md\`, \`23sec-findings.sarif\`, and \`dry-run-result.json\``,
          `- **Portal Runs List:** ${portalUrl}?tab=runs`,
          "",
          "| Score Identifier | Execution | Tokens |",
          "| :--- | :---: | ---: |",
          ...result.scores.map((s) => `| \`${s.scoreIdentifier}\` | **Dry Run (no-op)** | 0 |`),
          "",
          `_Pipeline verification succeeded. Disable \`dry_run\` and add your BYOK LLM secrets when ready to run a real zkTLS attestation._`,
        ]
      : [
          "## 23Security zkTLS + Git-Lock Attestation Submitted",
          "",
          `- **Run ID:** \`${result.runId}\``,
          `- **Status:** \`${result.status}\``,
          `- **SCM / Repository:** \`${preflightAuth.scmProvider}\` · \`${preflight.repository ?? preflightAuth.repository}\``,
          `- **Git Commit / Tree:** \`${snapshot.commitSha.slice(0, 12)}\` / \`${snapshot.treeSha.slice(0, 12)}\``,
          `- **Provenance:** Proxy-Mode TLS 1.3 zkTLS + SHA-256 Snapshot Commitment + ML-DSA-87`,
          ...(sandboxOut && sandboxOut.metadata.toolsExecuted.length > 0
            ? [
                `- **Sandbox Execution:** ${sandboxOut.metadata.toolsExecuted.join(", ")} (${sandboxOut.results.length} check(s) · ${sandboxOut.metadata.testsPassed} passed / ${sandboxOut.metadata.testsFailed} failed · transcript sealed locally)`,
              ]
            : sandboxEnabled
              ? [`- **Sandbox Execution:** 0 checks executed (${sandboxOut?.skippedNotices.map((n) => n.tool).join(", ") || "none available"})`]
              : []),
          ...(evidenceVaultMeta
            ? [
                `- **Crypto-Sealed Auditor Vault:** \`${evidenceVaultMeta.encryptionAlg}\` (${evidenceVaultMeta.controlsPassed}/${evidenceVaultMeta.controlsEvaluated} controls${sealAuditArtifacts ? " + sealed private audit artifacts" : ""} · sinks: ${evidenceVaultMeta.sinks.join(", ")})`,
              ]
            : []),
          ...evidenceDeliveries
            .filter((d) => d.ok && !d.deferred)
            .map((d) => `- **Evidence Delivered (${d.sink}):** \`${d.location}\``),
          ...evidenceDeliveries
            .filter((d) => d.deferred)
            .map(
              (d) =>
                `- **Evidence Hand-Off (${d.sink}):** Deferred to isolated \`push_evidence_branch\` job (\`${d.location}\`) — \`attest\` stays strictly \`contents: read\` (set \`SEC23_EVIDENCE_GIT_TOKEN\` to push directly).`,
            ),
          ...evidenceDeliveries
            .filter((d) => !d.ok)
            .map((d) => `- **Evidence Sink Warning (${d.sink}):** ${d.error ?? "Delivery failed"}`),
          `- **Private Artifacts:** \`compliance-report.md\`, \`23sec-findings.sarif\`, and \`snapshot-opening-*.json\` saved strictly locally (never sent to 23Security)`,
          `- **Portal Dashboard:** ${portalUrl}`,
          ...(typeof result.remainingCredits === "number"
            ? [
                `- **Remaining Company Credits:** \`${result.remainingCredits}\`${
                  result.autoTopUpRefilled && result.autoTopUpRefilled > 0
                    ? ` _(auto-top-up refilled +${result.autoTopUpRefilled})_`
                    : ""
                }`,
              ]
            : []),
          "",
          "| Score Identifier | 23Sec Score | Grade |",
          "| :--- | ---: | :---: |",
          ...result.scores.map((s) => `| \`${s.scoreIdentifier}\` | **${s.score} / 950** | **${s.grade}** |`),
          "",
          result.status === "published"
            ? "_Published immediately to your 23Security Trust Page (`auto_publish: true`)._"
            : `_Download your private CI artifacts to review findings, then approve publication in your [23Security Portal](${portalUrl})._`,
        ];
    appendStepSummary(env, summaryLines);
    console.log(summaryLines.join("\n"));
  } catch (err) {
    // Guaranteed Credit Return: immediately release any held credit when a run fails out early
    if (!submittedSuccessfully && preflight.reservationId && !dryRun) {
      const releaseAuth =
        preflightAuth.authKind === "github_oidc"
          ? await detectRunnerAuth({ env, workspaceDir: workspace, platformApiOrigin }).catch(() => preflightAuth)
          : preflightAuth;
      const reason = err instanceof Error ? err.message : String(err);
      const released = await releasePlatformCreditReservation({
        platformApiOrigin,
        oidcToken: releaseAuth.bearerToken,
        companySlug,
        reservationId: preflight.reservationId,
        reason,
      });
      const releaseNote = released.released
        ? `Reserved credit (${preflight.reservationId}) was automatically returned to ${companySlug} (remaining: ${released.remainingCredits ?? preflight.remainingCredits}).`
        : `Credit reservation ${preflight.reservationId} will auto-release upon TTL expiry.`;
      console.error(`[23Security] Early fail-out — ${releaseNote}`);
      appendStepSummary(env, [
        "## 23Security Run Aborted Early — Credit Returned",
        "",
        `- **Reason:** ${reason}`,
        `- **Billing Protection:** ${releaseNote}`,
      ]);
    }
    throw err;
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
