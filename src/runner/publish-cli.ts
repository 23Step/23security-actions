#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { assertUntamperedRunnerEnvironment } from "../models.js";
import { fetchGitHubOidcToken } from "./engine.js";

function appendStepSummary(env: Record<string, string | undefined>, lines: string[]): void {
  if (env.GITHUB_STEP_SUMMARY) {
    writeFileSync(env.GITHUB_STEP_SUMMARY, `${lines.join("\n")}\n`, { flag: "a" });
  }
}

async function main(): Promise<void> {
  const env = process.env;
  const runId = (env.INPUT_RUN_ID ?? "").trim();
  const action = (env.INPUT_ACTION ?? "publish").trim().toLowerCase();
  const platformApiOrigin = "https://api.23security.io";

  assertUntamperedRunnerEnvironment({ env });

  if (!/^run_[a-zA-Z0-9_-]{4,64}$/.test(runId)) {
    throw new Error(`Invalid run_id input: "${runId}"`);
  }
  if (action !== "publish" && action !== "reject") {
    throw new Error(`Invalid action "${action}". Expected "publish" or "reject".`);
  }

  const oidcToken = await fetchGitHubOidcToken(env, platformApiOrigin);
  const res = await fetch(
    `${platformApiOrigin}/api/v1/attestations/${encodeURIComponent(runId)}/${action}`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${oidcToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({}),
    },
  );

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`23Security ${action} request failed (HTTP ${res.status}): ${errText}`);
  }

  const data = (await res.json()) as { runId: string; status: string; companySlug?: string };
  appendStepSummary(env, [
    `## 23Security Attestation ${action === "publish" ? "Published" : "Closed"}`,
    "",
    `- **Run ID:** \`${data.runId}\``,
    `- **Status:** \`${data.status}\``,
    ...(data.companySlug
      ? [`- **Trust Page:** https://23security.io/company/${data.companySlug}`]
      : []),
  ]);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
