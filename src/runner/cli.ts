#!/usr/bin/env node
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  ApprovedModelId,
  assertUntamperedRunnerEnvironment,
  getApprovedModelSpec,
  isApprovedModelId,
} from "../models.js";
import { computePromptDigest, getTestingProfile } from "../profiles.js";
import { readGitTreeReadOnly } from "../git-snapshot.js";
import { readOptionalCompanyProfile } from "../sanitizer.js";
import { computeSystemPromptSha256, detectRunnerAuth } from "../zktls.js";
import {
  DryRunNoOpEvaluator,
  ZkTlsProverEvaluator,
  executeAttestationRun,
  runPlatformPreflightCheck,
} from "./engine.js";

function appendStepSummary(env: Record<string, string | undefined>, lines: string[]): void {
  if (env.GITHUB_STEP_SUMMARY) {
    writeFileSync(env.GITHUB_STEP_SUMMARY, `${lines.join("\n")}\n`, { flag: "a" });
  }
}

function appendGitHubOutput(env: Record<string, string | undefined>, key: string, value: string): void {
  if (env.GITHUB_OUTPUT) {
    writeFileSync(env.GITHUB_OUTPUT, `${key}=${value}\n`, { flag: "a" });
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
        "  --company <slug>          Registered 23Security company slug",
        "  --profiles <csv>          Comma-separated methodology profiles (default: crest)",
        "  --models <csv>            Comma-separated approved V1.0 models",
        "  --repo-dir <path>         Git workspace path (default: GITHUB_WORKSPACE / CI_PROJECT_DIR / cwd)",
        "  --commit-ref <ref>        Git commit/ref to snapshot from object storage (default: HEAD)",
        "  --artifact-dir <dir>      Local directory for private reports & openings (default: .23security-artifacts)",
        "  --auto-publish            Publish immediately without manual portal review",
        "  --skip-if-no-credits      Exit 0 cleanly during pre-flight if 0 credits remain",
        "  --dry-run                 Verify CI auth, repo binding, Git snapshot & Portal delivery without calling AI models, zkTLS, BYOK keys, or spending credits",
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

  const skipIfNoCredits =
    cli["skip-if-no-credits"] === true ||
    (env.INPUT_SKIP_IF_NO_CREDITS ?? env.SEC23_SKIP_IF_NO_CREDITS ?? "false").trim().toLowerCase() === "true";
  const autoPublish =
    cli["auto-publish"] === true ||
    (env.INPUT_AUTO_PUBLISH ?? env.SEC23_AUTO_PUBLISH ?? "false").trim().toLowerCase() === "true";
  const dryRun =
    cli["dry-run"] === true ||
    cli.dry_run === true ||
    (env.INPUT_DRY_RUN ?? env.SEC23_DRY_RUN ?? "false").trim().toLowerCase() === "true";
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
  if (env.SEC23_LOCAL_DEV_API) {
    const parsedDev = new URL(env.SEC23_LOCAL_DEV_API);
    if (parsedDev.hostname === "127.0.0.1" || parsedDev.hostname === "localhost") {
      platformApiOrigin = parsedDev.origin;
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

  const rawModels = String(
    cli.models ?? env.INPUT_MODELS ?? env.SEC23_MODELS ?? "gemini-neon xhard,opus 5.6 max,Astra 6.3 max",
  )
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const modelIds: ApprovedModelId[] = [];
  for (const m of rawModels) {
    if (!isApprovedModelId(m)) {
      throw new Error(`Rejected unapproved model input: "${m}"`);
    }
    const spec = getApprovedModelSpec(m);
    if (!dryRun && !(env[spec.apiKeyEnvVar] ?? "").trim()) {
      throw new Error(
        `Missing BYOK API key secret "${spec.apiKeyEnvVar}" for approved model "${spec.modelId}".`,
      );
    }
    modelIds.push(m);
  }

  // Step 1: Read committed Git tree snapshot strictly from Git object storage (commitSha + treeSha)
  const snapshot = readGitTreeReadOnly({ rootDir: workspace, commitRef });
  const companyProfile = readOptionalCompanyProfile(workspace);

  // Step 2: Auto-detect CI auth (GitHub OIDC, GitLab OIDC, or scoped SEC23_RUN_TOKEN) & run Pre-Flight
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
      : `[23Security] Pre-flight passed (${preflightAuth.authKind} / ${preflightAuth.scmProvider}) for ${companySlug} (${preflight.repository ?? preflightAuth.repository}) — commit=${snapshot.commitSha.slice(0, 10)} tree=${snapshot.treeSha.slice(0, 10)} — ${preflight.remainingCredits} credit(s) available.`,
  );

  // Step 3: Execute independent Proxy-Mode TLS 1.3 zkTLS multi-model BYOK evaluation (or no-op in dry_run mode)
  const {
    sanitizedPayload,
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
    verifierWsUrl: dryRun ? undefined : preflight.verifierWsUrl,
    sessionTickets: dryRun ? undefined : preflight.sessionTickets,
    evaluator: dryRun ? new DryRunNoOpEvaluator() : new ZkTlsProverEvaluator({ env }),
  });

  // Persist confidential vulnerability reports & private TLSNotary commitment openings STRICTLY locally
  // for upload as private CI artifacts. They are NEVER transmitted to 23Security.
  mkdirSync(artifactDir, { recursive: true });
  writeFileSync(join(artifactDir, "compliance-report.md"), privateComplianceReportMarkdown, "utf8");
  writeFileSync(join(artifactDir, "23sec-findings.sarif"), privateComplianceReportSarif, "utf8");
  for (const opening of snapshotOpenings) {
    const safeName = opening.scoreIdentifier.replace(/[^a-zA-Z0-9._-]/g, "_");
    writeFileSync(
      join(artifactDir, `snapshot-opening-${safeName}.json`),
      `${JSON.stringify(opening, null, 2)}\n`,
      "utf8",
    );
  }

  // Step 4: Refresh short-lived OIDC token if running on GitHub Actions (avoids 5-min TTL expiry)
  const submitAuth =
    preflightAuth.authKind === "github_oidc"
      ? await detectRunnerAuth({ env, workspaceDir: workspace, platformApiOrigin })
      : preflightAuth;

  // Provable Zero-Vulnerability-Transmission: ONLY sanitizedPayload (+ verifier-signed zkTLS receipts in normal mode) leave this runner!
  const submitResponse = await fetch(`${platformApiOrigin}/api/v1/attestations/submit`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${submitAuth.bearerToken}`,
    },
    body: JSON.stringify({
      sanitizedPayload,
      ...(dryRun ? { dryRun: true } : { zktlsReceipts }),
      autoPublish: dryRun ? false : autoPublish,
      ...(companyProfile ? { companyProfile } : {}),
    }),
  });

  if (!submitResponse.ok) {
    const errText = await submitResponse.text();
    throw new Error(`23Security attestation submission rejected (HTTP ${submitResponse.status}): ${errText}`);
  }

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

  appendGitHubOutput(env, "run_id", result.runId);
  appendGitHubOutput(env, "status", result.status);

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
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
