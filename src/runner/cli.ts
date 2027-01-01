#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import {
  ApprovedModelId,
  assertUntamperedRunnerEnvironment,
  getApprovedModelSpec,
  isApprovedModelId,
} from "../models.js";
import { getTestingProfile } from "../profiles.js";
import { readRepositoryReadOnly } from "../repo-reader.js";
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

async function main(): Promise<void> {
  const env = process.env;
  const companySlug = env.INPUT_COMPANY_SLUG ?? "";
  const repositoryId = env.GITHUB_REPOSITORY_ID ?? env.INPUT_REPOSITORY_ID ?? "";
  const commitSha = env.GITHUB_SHA ?? env.INPUT_COMMIT_SHA ?? "";
  const skipIfNoCredits = (env.INPUT_SKIP_IF_NO_CREDITS ?? "false").trim().toLowerCase() === "true";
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

  // Step 1: Pre-flight OIDC + credit availability check BEFORE invoking any BYOK LLM APIs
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
    const checkoutUrl = preflight.checkoutUrl ?? "https://buy.stripe.com/9B6bIU2F8aOl4rEazSfjG00";
    const summaryLines = [
      "## 23Security Pre-Flight Halted — No Run Credits Available",
      "",
      `- **Repository:** \`${repoLabel}\``,
      `- **Remaining Credits:** \`0\``,
      `- **BYOK LLM Tokens Spent:** \`0\` (aborted cleanly before calling any model provider)`,
      `- **Reason:** ${preflight.error ?? "No unused run credits found for this repository."}`,
      "",
      `Purchase additional $100 USD run credits at [Stripe Checkout](${checkoutUrl}) or configure a recurring daily/weekly/monthly subscription or auto-top-up at [23security.io/start](https://23security.io/start).`,
    ];
    appendStepSummary(env, summaryLines);

    if (skipIfNoCredits) {
      console.log(
        `::notice::23Security pre-flight skipped cleanly (0 credits remaining for ${repoLabel}; skip_if_no_credits=true). Zero BYOK LLM tokens were spent.`,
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
      `[23Security] Pre-flight passed for ${preflight.githubRepository ?? companySlug}: ${preflight.remainingCredits} credit(s) available${preflight.autoTopUpTriggered ? " (auto-top-up refilled)" : ""}.`,
    );
  }

  // Step 2: Read-only repository snapshot & independent multi-model BYOK evaluation
  const workspace = env.GITHUB_WORKSPACE ?? process.cwd();
  const snapshot = readRepositoryReadOnly({ rootDir: workspace });

  const { sanitizedPayload, privateComplianceReportMarkdown } = await executeAttestationRun({
    companySlug,
    repositoryId,
    commitSha,
    profileIds,
    modelIds,
    snapshot,
    env,
    evaluator: new OfficialProviderEvaluator(),
  });

  // Step 3: Mint a fresh GitHub OIDC token right before submission (avoids 5-min TTL expiry during long runs)
  const submitOidcToken = await fetchGitHubOidcToken(env, platformApiOrigin);

  const submitResponse = await fetch(`${platformApiOrigin}/api/v1/attestations/submit`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${submitOidcToken}`,
    },
    body: JSON.stringify({
      sanitizedPayload,
      // Routed directly to the customer's private compliance repo PR; never persisted publicly
      privateComplianceReportMarkdown,
    }),
  });

  if (!submitResponse.ok) {
    const errText = await submitResponse.text();
    throw new Error(`23Security attestation submission rejected (HTTP ${submitResponse.status}): ${errText}`);
  }

  const result = (await submitResponse.json()) as {
    runId: string;
    compliancePrUrl?: string;
    remainingCredits?: number;
    autoTopUpRefilled?: number;
    scores: Array<{ scoreIdentifier: string; score: number; grade: string }>;
  };

  const summaryLines = [
    "## 23Security Cryptographic Attestation Submitted",
    "",
    `- **Run ID:** \`${result.runId}\``,
    `- **Compliance PR:** ${result.compliancePrUrl ?? "Created in private compliance repository"}`,
    ...(typeof result.remainingCredits === "number"
      ? [
          `- **Remaining Repo Credits:** \`${result.remainingCredits}\`${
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
    "_Merge the Pull Request in your private 23Security compliance repository to publish these sanitized scores to 23Security.io._",
  ];
  appendStepSummary(env, summaryLines);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
