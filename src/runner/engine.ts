import { z } from "zod";
import {
  APPROVED_MODELS,
  ApprovedModelId,
  ApprovedModelSpec,
  assertUntamperedRunnerEnvironment,
  getApprovedModelSpec,
} from "../models.js";
import {
  ACTION_VERSION,
  TestingProfile,
  computePromptDigest,
  getTestingProfile,
} from "../profiles.js";
import { RepoSnapshot } from "../repo-reader.js";
import {
  SanitizedModelAttestation,
  SanitizedRunPayload,
  validateSanitizedRunPayload,
} from "../sanitizer.js";
import { SeverityCountsSchema, compute23SecScore } from "../scoring.js";

export const PrivateFindingSchema = z.object({
  id: z.string(),
  severity: z.enum(["critical", "high", "medium", "low", "info"]),
  domain: z.string(),
  title: z.string(),
  location: z.string(),
  description: z.string(),
  remediation: z.string(),
});

export const ModelRawEvaluationSchema = z.object({
  severityCounts: SeverityCountsSchema,
  domainCoverageScore: z.number().int().min(0).max(100),
  tokenUsage: z.object({
    inputTokens: z.number().int().min(0),
    outputTokens: z.number().int().min(0),
    totalTokens: z.number().int().min(0),
  }),
  privateFindings: z.array(PrivateFindingSchema),
});

export type PrivateFinding = z.infer<typeof PrivateFindingSchema>;
export type ModelRawEvaluation = z.infer<typeof ModelRawEvaluationSchema>;

export interface ModelEvaluator {
  evaluate(params: {
    model: ApprovedModelSpec;
    profiles: readonly TestingProfile[];
    snapshot: RepoSnapshot;
    apiKey: string;
  }): Promise<ModelRawEvaluation>;
}

/**
 * Production evaluator calling ONLY pinned official LLM provider origins.
 * Custom base URL overrides are rejected before this class is ever invoked.
 */
export class OfficialProviderEvaluator implements ModelEvaluator {
  async evaluate(params: {
    model: ApprovedModelSpec;
    profiles: readonly TestingProfile[];
    snapshot: RepoSnapshot;
    apiKey: string;
  }): Promise<ModelRawEvaluation> {
    const { model, profiles, snapshot, apiKey } = params;
    if (!apiKey || apiKey.trim().length === 0) {
      throw new Error(`Missing BYOK API key environment variable "${model.apiKeyEnvVar}" for "${model.modelId}".`);
    }

    const endpoint = new URL(model.pinnedApiPath, model.pinnedEndpointOrigin);
    if (endpoint.origin !== model.pinnedEndpointOrigin || endpoint.protocol !== "https:") {
      throw new Error(`Anti-tampering violation: non-pinned endpoint "${endpoint.toString()}".`);
    }

    const systemPrompt = profiles.map((p) => `[${p.id}@${p.version}] ${p.systemPrompt}`).join("\n\n");
    const assessmentPrompt = [
      "Execute an independent security evaluation using ONLY these methodology-aligned profiles:",
      ...profiles.map((p) => `- ${p.name} (${p.id}@${p.version}): ${p.assessmentPrompt}`),
      "",
      `Repository read-only snapshot (${snapshot.filesAnalyzed} files, ${snapshot.totalBytesAnalyzed} bytes):`,
      ...snapshot.entries.map((e) => `--- FILE: ${e.relativePath} ---\n${e.content}`),
      "",
      "Return ONLY valid JSON matching { severityCounts, domainCoverageScore, privateFindings }.",
    ].join("\n");

    let response: Response;
    if (model.provider === "google") {
      response = await fetch(endpoint.toString(), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": apiKey,
        },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: systemPrompt }] },
          contents: [{ role: "user", parts: [{ text: assessmentPrompt }] }],
          generationConfig: { responseMimeType: "application/json", temperature: 0 },
        }),
      });
    } else if (model.provider === "anthropic") {
      response = await fetch(endpoint.toString(), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": apiKey,
          "anthropic-version": "2025-01-01",
        },
        body: JSON.stringify({
          model: model.modelId,
          max_tokens: 8192,
          temperature: 0,
          system: systemPrompt,
          messages: [{ role: "user", content: assessmentPrompt }],
        }),
      });
    } else {
      response = await fetch(endpoint.toString(), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model: model.modelId,
          temperature: 0,
          instructions: systemPrompt,
          input: assessmentPrompt,
        }),
      });
    }

    if (!response.ok) {
      throw new Error(`Provider "${model.provider}" returned HTTP ${response.status} for model "${model.modelId}".`);
    }

    const body = (await response.json()) as Record<string, unknown>;
    const rawText = extractProviderText(model.provider, body);
    const parsedJson = JSON.parse(rawText) as Record<string, unknown>;
    const usage = extractTokenUsage(model.provider, body, assessmentPrompt.length, rawText.length);

    return ModelRawEvaluationSchema.parse({
      severityCounts: parsedJson.severityCounts,
      domainCoverageScore: parsedJson.domainCoverageScore,
      tokenUsage: usage,
      privateFindings: parsedJson.privateFindings ?? [],
    });
  }
}

function extractProviderText(provider: ApprovedModelSpec["provider"], body: Record<string, unknown>): string {
  if (provider === "google") {
    const candidates = body.candidates as Array<{ content?: { parts?: Array<{ text?: string }> } }> | undefined;
    const text = candidates?.[0]?.content?.parts?.[0]?.text;
    if (text) return text;
  }
  if (provider === "anthropic") {
    const content = body.content as Array<{ text?: string }> | undefined;
    const text = content?.[0]?.text;
    if (text) return text;
  }
  const outputText = body.output_text;
  if (typeof outputText === "string") return outputText;
  throw new Error(`Unable to extract structured JSON response from provider "${provider}".`);
}

function extractTokenUsage(
  provider: ApprovedModelSpec["provider"],
  body: Record<string, unknown>,
  inputChars: number,
  outputChars: number,
): { inputTokens: number; outputTokens: number; totalTokens: number } {
  if (provider === "google") {
    const meta = body.usageMetadata as { promptTokenCount?: number; candidatesTokenCount?: number; totalTokenCount?: number } | undefined;
    if (meta?.promptTokenCount !== undefined && meta?.candidatesTokenCount !== undefined) {
      return {
        inputTokens: meta.promptTokenCount,
        outputTokens: meta.candidatesTokenCount,
        totalTokens: meta.totalTokenCount ?? meta.promptTokenCount + meta.candidatesTokenCount,
      };
    }
  }
  const usage = body.usage as { input_tokens?: number; output_tokens?: number; total_tokens?: number } | undefined;
  if (usage?.input_tokens !== undefined && usage?.output_tokens !== undefined) {
    return {
      inputTokens: usage.input_tokens,
      outputTokens: usage.output_tokens,
      totalTokens: usage.total_tokens ?? usage.input_tokens + usage.output_tokens,
    };
  }
  const approxIn = Math.ceil(inputChars / 4);
  const approxOut = Math.ceil(outputChars / 4);
  return { inputTokens: approxIn, outputTokens: approxOut, totalTokens: approxIn + approxOut };
}

export interface RunAttestationOptions {
  companySlug: string;
  repositoryId: string;
  commitSha: string;
  profileIds: readonly string[];
  modelIds: readonly ApprovedModelId[];
  snapshot: RepoSnapshot;
  env: Record<string, string | undefined>;
  evaluator: ModelEvaluator;
  allowLocalDryRun?: boolean;
}

export interface DualChannelRunOutput {
  /** Strictly sanitized payload (zero code, zero file paths, zero vulnerability details). */
  sanitizedPayload: SanitizedRunPayload;
  /** Detailed report routed EXCLUSIVELY to the customer's private compliance repository PR. */
  privateComplianceReportMarkdown: string;
}

export async function executeAttestationRun(options: RunAttestationOptions): Promise<DualChannelRunOutput> {
  assertUntamperedRunnerEnvironment({
    env: options.env,
    allowLocalDryRun: options.allowLocalDryRun,
  });

  if (options.profileIds.length === 0) {
    throw new Error("At least one testing profile must be selected.");
  }
  if (options.modelIds.length === 0) {
    throw new Error("At least one approved V1.0 model must be selected.");
  }

  const profiles = options.profileIds.map((id) => getTestingProfile(id));
  const avgRigor = profiles.reduce((acc, p) => acc + p.rigorWeight, 0) / profiles.length;
  const profileRefs = profiles.map((p) => ({
    profileId: p.id,
    version: p.version,
    promptDigest: computePromptDigest(p),
  }));

  const modelSpecs = options.modelIds.map((id) => getApprovedModelSpec(id));
  const sanitizedResults: SanitizedModelAttestation[] = [];
  const privateSections: string[] = [];

  // Execute each approved model strictly independently
  for (const spec of modelSpecs) {
    const apiKey = options.env[spec.apiKeyEnvVar] ?? (options.allowLocalDryRun ? "local-dry-run-key" : "");
    const rawEval = await options.evaluator.evaluate({
      model: spec,
      profiles,
      snapshot: options.snapshot,
      apiKey,
    });

    const computed = compute23SecScore({
      severityCounts: rawEval.severityCounts,
      domainCoverageScore: rawEval.domainCoverageScore,
      averageRigorWeight: avgRigor,
    });

    sanitizedResults.push({
      schemaVersion: "23sec.attestation.v1",
      scoreIdentifier: spec.scoreIdentifier,
      modelId: spec.modelId,
      score: computed.score,
      maxScore: computed.maxScore,
      grade: computed.grade,
      severityCounts: rawEval.severityCounts,
      domainCoverageScore: rawEval.domainCoverageScore,
      tokenUsage: rawEval.tokenUsage,
      evaluatedAt: new Date().toISOString(),
    });

    privateSections.push(renderPrivateModelSection(spec, computed.score, computed.grade, rawEval));
  }

  const sanitizedPayload = validateSanitizedRunPayload({
    schemaVersion: "23sec.run.v1",
    companySlug: options.companySlug,
    repositoryId: options.repositoryId,
    commitSha: options.commitSha,
    actionVersion: ACTION_VERSION,
    profiles: profileRefs,
    scopeStats: {
      filesAnalyzed: options.snapshot.filesAnalyzed,
      totalBytesAnalyzed: options.snapshot.totalBytesAnalyzed,
    },
    modelResults: sanitizedResults,
  });

  const privateComplianceReportMarkdown = [
    `# 23Security Private Compliance Report — ${options.companySlug}`,
    "",
    "> **CONFIDENTIAL — PRIVATE COMPLIANCE REPOSITORY ONLY.**",
    "> Detailed findings below are NEVER published to `23Security.com.au` or the public Leaderboard.",
    "> Merging this Pull Request publishes ONLY the sanitized cryptographic 23Sec scores and severity tallies.",
    "",
    `- **Repository ID:** \`${options.repositoryId}\``,
    `- **Commit SHA:** \`${options.commitSha}\``,
    `- **Action Version:** \`${ACTION_VERSION}\``,
    `- **Testing Profiles:** ${profiles.map((p) => `${p.name} (\`${p.id}@v${p.version}\`)`).join(", ")}`,
    `- **Files Analyzed (Read-Only):** ${options.snapshot.filesAnalyzed} (${options.snapshot.totalBytesAnalyzed} bytes)`,
    "",
    "## Independent 23Sec Model Scores",
    "",
    "| Score Identifier | Model | Score (0–950) | Grade | Critical | High | Medium | Low | Info |",
    "| :--- | :--- | ---: | :---: | ---: | ---: | ---: | ---: | ---: |",
    ...sanitizedResults.map(
      (r) =>
        `| \`${r.scoreIdentifier}\` | \`${r.modelId}\` | **${r.score}** | **${r.grade}** | ${r.severityCounts.critical} | ${r.severityCounts.high} | ${r.severityCounts.medium} | ${r.severityCounts.low} | ${r.severityCounts.info} |`,
    ),
    "",
    ...privateSections,
  ].join("\n");

  return {
    sanitizedPayload,
    privateComplianceReportMarkdown,
  };
}

function renderPrivateModelSection(
  spec: ApprovedModelSpec,
  score: number,
  grade: string,
  raw: ModelRawEvaluation,
): string {
  const lines = [
    `## Detailed Findings — ${spec.scoreIdentifier} (\`${spec.modelId}\`)`,
    `Score: **${score} / 950 (${grade})** | Domain Coverage: **${raw.domainCoverageScore}%** | Tokens: ${raw.tokenUsage.totalTokens.toLocaleString()}`,
    "",
  ];
  if (raw.privateFindings.length === 0) {
    lines.push("_No material findings reported by this model._", "");
    return lines.join("\n");
  }
  for (const finding of raw.privateFindings) {
    lines.push(
      `### [${finding.severity.toUpperCase()}] ${finding.id}: ${finding.title}`,
      `- **Control Domain:** ${finding.domain}`,
      `- **Location:** \`${finding.location}\``,
      `- **Analysis:** ${finding.description}`,
      `- **Remediation:** ${finding.remediation}`,
      "",
    );
  }
  return lines.join("\n");
}

export async function fetchGitHubOidcToken(
  env: Record<string, string | undefined>,
  audience = "https://api.23security.com.au",
): Promise<string> {
  const requestUrl = env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const requestToken = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!requestUrl || !requestToken) {
    throw new Error(
      "Missing GitHub OIDC environment variables (ACTIONS_ID_TOKEN_REQUEST_URL / ACTIONS_ID_TOKEN_REQUEST_TOKEN). Ensure workflow permissions include `id-token: write`.",
    );
  }
  const url = new URL(requestUrl);
  url.searchParams.set("audience", audience);
  const res = await fetch(url.toString(), {
    headers: { Authorization: `Bearer ${requestToken}` },
  });
  if (!res.ok) {
    throw new Error(`Failed to mint GitHub OIDC token: HTTP ${res.status}`);
  }
  const data = (await res.json()) as { value?: string };
  if (!data.value) {
    throw new Error("GitHub OIDC endpoint returned an empty token.");
  }
  return data.value;
}

export { APPROVED_MODELS };
