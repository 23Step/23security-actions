#!/usr/bin/env node
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  ApprovedModelId,
  assertUntamperedRunnerEnvironment,
  getApprovedModelSpec,
  isApprovedModelId,
} from "../models.js";
import { getTestingProfile } from "../profiles.js";
import { readRepositoryReadOnly } from "../repo-reader.js";
import { readOptionalCompanyProfile } from "../sanitizer.js";
import {
  OfficialProviderEvaluator,
  executeAttestationRun,
  fetchGitHubOidcToken,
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

async function main(): Promise<void> {
  const env = process.env;
  const companySlug = env.INPUT_COMPANY_SLUG ?? "";
  const repositoryId = env.GITHUB_REPOSITORY_ID ?? env.INPUT_REPOSITORY_ID ?? "";
  const commitSha = env.GITHUB_SHA ?? env.INPUT_COMMIT_SHA ?? "";
  const skipIfNoCredits = (env.INPUT_SKIP_IF_NO_CREDITS ?? "false").trim().toLowerCase() === "true";
  const autoPublish = (env.INPUT_AUTO_PUBLISH ?? "false").trim().toLowerCase() === "true";
  const artifactDir = env.INPUT_ARTIFACT_DIR?.trim() || ".23security-artifacts";
  const platformApiOrigin = "https://api.23security.io"; // Pinned official origin (never overridable)

  // Fail fast locally on runner tampering before making any network or LLM calls
  assertUntamperedRunnerEnvironment({ env });

  const profileIds = (env.INPUT_PROFILES ?? "crest")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (profileIds.length === 0) {
    throw new Error("At least one testing profile must be selected.");
  }
  for (const id of profileIds) {
    getTestingProfile(id);
  }

  const rawModels = (env.INPUT_MODELS ?? "gemini-neon xhard,opus 5.6 max,Astra 6.3 max")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const modelIds: ApprovedModelId[] = [];
  for (const m of rawModels) {
    if (!isApprovedModelId(m)) {
      throw new Error(`Rejected unapproved model input: "${m}"`);
    }
    const spec = getApprovedModelSpec(m);
    if (!(env[spec.apiKeyEnvVar] ?? "").trim()) {
      throw new Error(
        `Missing BYOK API key secret "${spec.apiKeyEnvVar}" for approved model "${spec.modelId}".`,
      );
    }
    modelIds.push(m);
  }

  // Step 1: Pre-flight OIDC + company registration + pooled credit check BEFORE invoking BYOK LLMs
  const preflightOidcToken = await fetchGitHubOidcToken(env, platformApiOrigin);
  const preflight = await runPlatformPreflightCheck({
    platformApiOrigin,
    oidcToken: preflightOidcToken,
    companySlug,
    repositoryId,
    commitSha,
  });

  if (!preflight.ready) {
    const repoLabel = preflight.githubRepository ?? env.GITHUB_REPOSITORY ?? repositoryId;
    const portalUrl = `https://23security.io/portal/${encodeURIComponent(companySlug)}`;
    const summaryLines = [
      "## 23Security Pre-Flight Halted — No Run Credits Available",
      "",
      `- **Company:** \`${companySlug}\``,
      `- **Repository:** \`${repoLabel}\``,
      `- **Remaining Company Credits:** \`0\``,
      `- **BYOK LLM Tokens Spent:** \`0\` (aborted cleanly before calling any model provider)`,
      `- **Reason:** ${preflight.error ?? "No unused run credits found for this company."}`,
      "",
      `Fund credits or configure a recurring subscription / auto-top-up in your [23Security Portal](${portalUrl}).`,
    ];
    appendStepSummary(env, summaryLines);

    if (skipIfNoCredits) {
      console.log(
        `::notice::23Security pre-flight skipped cleanly (0 credits remaining for ${companySlug} / ${repoLabel}; skip_if_no_credits=true). Zero BYOK LLM tokens were spent.`,
      );
      return;
    }

    throw new Error(
      `23Security pre-flight aborted before LLM execution (0 credits remaining; zero BYOK tokens spent): ${preflight.error ?? "No unused run credit found."}`,
    );
  }

  if (preflight.unsupportedEndpoint) {
    console.warn("[23Security] Platform pre-flight endpoint unavailable (HTTP 404); continuing directly to evaluation.");
  } else {
    console.log(
      `[23Security] Pre-flight passed for ${companySlug} (${preflight.githubRepository ?? repositoryId}): ${preflight.remainingCredits} company credit(s) available${preflight.autoTopUpTriggered ? " (auto-top-up refilled)" : ""}.`,
    );
  }

  // Step 2: Read-only repository snapshot & independent multi-model BYOK evaluation
  const workspace = env.GITHUB_WORKSPACE ?? process.cwd();
  const companyProfile = readOptionalCompanyProfile(workspace);
  const snapshot = readRepositoryReadOnly({ rootDir: workspace });

  const {
    sanitizedPayload,
    privateComplianceReportMarkdown,
    privateComplianceReportSarif,
  } = await executeAttestationRun({
    companySlug,
    repositoryId,
    commitSha,
    profileIds,
    modelIds,
    snapshot,
    env,
    evaluator: new OfficialProviderEvaluator(),
  });

  // Persist confidential vulnerability reports STRICTLY locally inside this GitHub-hosted runner
  // for upload as a private customer-only GitHub Actions Artifact. They are NEVER transmitted to 23Security.
  mkdirSync(artifactDir, { recursive: true });
  writeFileSync(join(artifactDir, "compliance-report.md"), privateComplianceReportMarkdown, "utf8");
  writeFileSync(join(artifactDir, "23sec-findings.sarif"), privateComplianceReportSarif, "utf8");

  // Step 3: Mint a fresh GitHub OIDC token right before submission (avoids 5-min TTL expiry during long runs)
  const submitOidcToken = await fetchGitHubOidcToken(env, platformApiOrigin);

  // Provable Zero-Vulnerability-Transmission: ONLY `sanitizedPayload` (+ optional branding) ever leaves this runner!
  const submitResponse = await fetch(`${platformApiOrigin}/api/v1/attestations/submit`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${submitOidcToken}`,
    },
    body: JSON.stringify({
      sanitizedPayload,
      autoPublish,
      ...(companyProfile ? { companyProfile } : {}),
    }),
  });

  if (!submitResponse.ok) {
    const errText = await submitResponse.text();
    throw new Error(`23Security attestation submission rejected (HTTP ${submitResponse.status}): ${errText}`);
  }

  const result = (await submitResponse.json()) as {
    runId: string;
    status: "pending_approval" | "published";
    portalUrl?: string;
    remainingCredits?: number;
    autoTopUpRefilled?: number;
    scores: Array<{ scoreIdentifier: string; score: number; grade: string }>;
    signedBundles?: unknown[];
  };

  if (Array.isArray(result.signedBundles)) {
    writeFileSync(
      join(artifactDir, "attestation.json"),
      `${JSON.stringify({ runId: result.runId, bundles: result.signedBundles }, null, 2)}\n`,
      "utf8",
    );
  }

  appendGitHubOutput(env, "run_id", result.runId);
  appendGitHubOutput(env, "status", result.status);

  const portalUrl = result.portalUrl ?? `https://23security.io/portal/${encodeURIComponent(companySlug)}`;
  const summaryLines = [
    "## 23Security Cryptographic Attestation Submitted",
    "",
    `- **Run ID:** \`${result.runId}\``,
    `- **Status:** \`${result.status}\``,
    `- **Private Vulnerability Report:** Uploaded strictly to this workflow run's private GitHub Actions Artifact (\`compliance-report.md\` + \`23sec-findings.sarif\`) — **never transmitted to 23Security**`,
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
      : `_Download the private artifact above to review findings, then approve publication in your [23Security Portal](${portalUrl}) or via your GitHub Environment approval job._`,
  ];
  appendStepSummary(env, summaryLines);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
