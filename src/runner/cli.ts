#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { ApprovedModelId, isApprovedModelId } from "../models.js";
import { readRepositoryReadOnly } from "../repo-reader.js";
import {
  OfficialProviderEvaluator,
  executeAttestationRun,
  fetchGitHubOidcToken,
} from "./engine.js";

async function main(): Promise<void> {
  const env = process.env;
  const companySlug = env.INPUT_COMPANY_SLUG ?? "";
  const repositoryId = env.GITHUB_REPOSITORY_ID ?? env.INPUT_REPOSITORY_ID ?? "";
  const commitSha = env.GITHUB_SHA ?? env.INPUT_COMMIT_SHA ?? "";
  const runAuthToken = env.RUN_AUTHORIZATION_TOKEN ?? "";
  const platformApiOrigin = "https://api.23security.io"; // Pinned official origin (never overridable)

  const profileIds = (env.INPUT_PROFILES ?? "crest")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const rawModels = (env.INPUT_MODELS ?? "gemini-neon xhard,opus 5.6 max,Astra 6.3 max")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const modelIds: ApprovedModelId[] = [];
  for (const m of rawModels) {
    if (!isApprovedModelId(m)) {
      throw new Error(`Rejected unapproved model input: "${m}"`);
    }
    modelIds.push(m);
  }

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

  const oidcToken = await fetchGitHubOidcToken(env, platformApiOrigin);

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Authorization: `Bearer ${oidcToken}`,
  };
  if (runAuthToken.trim().length > 0) {
    headers["X-23Sec-Run-Token"] = runAuthToken.trim();
  }

  const submitResponse = await fetch(`${platformApiOrigin}/api/v1/attestations/submit`, {
    method: "POST",
    headers,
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
    scores: Array<{ scoreIdentifier: string; score: number; grade: string }>;
  };

  if (env.GITHUB_STEP_SUMMARY) {
    const summaryLines = [
      "## 23Security Cryptographic Attestation Submitted",
      "",
      `- **Run ID:** \`${result.runId}\``,
      `- **Compliance PR:** ${result.compliancePrUrl ?? "Created in private compliance repository"}`,
      "",
      "| Score Identifier | 23Sec Score | Grade |",
      "| :--- | ---: | :---: |",
      ...result.scores.map((s) => `| \`${s.scoreIdentifier}\` | **${s.score} / 950** | **${s.grade}** |`),
      "",
      "_Merge the Pull Request in your private 23Security compliance repository to publish these sanitized scores to 23Security.io._",
    ];
    writeFileSync(env.GITHUB_STEP_SUMMARY, `${summaryLines.join("\n")}\n`, { flag: "a" });
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
