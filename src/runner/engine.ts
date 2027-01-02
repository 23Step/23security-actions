import { z } from "zod";
import {
  APPROVED_MODELS,
  ApprovedModelId,
  ApprovedModelSpec,
  assertUntamperedRunnerEnvironment,
  getApprovedModelSpec,
  isApprovedModelId,
  resolveModelInputs,
  resolveRuntimeModelSpec,
} from "../models.js";
import {
  ACTION_VERSION,
  TestingProfile,
  computePromptDigest,
  getTestingProfile,
} from "../profiles.js";
import { RepoSnapshot } from "../repo-reader.js";
import {
  type GitRepoSnapshot,
  type SnapshotCommitmentOpening,
  formatSnapshotPromptBody,
} from "../git-snapshot.js";
import {
  type ScmProvider,
  type SignedZkTlsReceipt,
  type ZkTlsProverInvocationInput,
  type ZkTlsProverInvocationResult,
  buildGitLockedAssessmentPrompt,
  buildSystemPrompt,
  invokeZkTlsProverBinary,
  resolveZkTlsProverBinary,
} from "../zktls.js";
import {
  SanitizedEvidenceVaultMetadataPayload,
  SanitizedModelAttestation,
  SanitizedRunPayload,
  SanitizedSandboxMetadataPayload,
  validateSanitizedRunPayload,
} from "../sanitizer.js";
import type { SandboxExecutionOutput } from "../sandbox.js";
import {
  type ConsistencyValidationOptions,
  SeverityCountsSchema,
  compute23SecScore,
  validateCrossModelGlobalConsistency,
  validateModelEvaluationConsistency,
} from "../scoring.js";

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

export interface ModelEvaluationResult extends ModelRawEvaluation {
  zktlsReceipt?: SignedZkTlsReceipt;
  snapshotOpening?: SnapshotCommitmentOpening;
}

export interface ModelEvaluator {
  evaluate(params: {
    model: ApprovedModelSpec;
    profiles: readonly TestingProfile[];
    snapshot: RepoSnapshot | GitRepoSnapshot;
    apiKey: string;
    sessionTicket?: string;
    verifierWsUrl?: string;
    sandboxTranscriptBody?: string;
  }): Promise<ModelEvaluationResult>;
}

/**
 * Deterministic no-op evaluator for `dry_run` pipeline verification mode.
 * Performs ZERO network calls, requires ZERO BYOK API keys, spends ZERO LLM tokens,
 * and opens ZERO zkTLS sessions.
 */
export class DryRunNoOpEvaluator implements ModelEvaluator {
  async evaluate(): Promise<ModelEvaluationResult> {
    return {
      severityCounts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      domainCoverageScore: 0,
      tokenUsage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 },
      privateFindings: [],
    };
  }
}

const ANTHROPIC_API_VERSION = "2026-10-21";

const ANTHROPIC_EVALUATION_JSON_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: ["severityCounts", "domainCoverageScore", "privateFindings"],
  properties: {
    severityCounts: {
      type: "object",
      additionalProperties: false,
      required: ["critical", "high", "medium", "low", "info"],
      properties: {
        critical: { type: "integer", description: "Non-negative integer count of critical severity findings." },
        high: { type: "integer", description: "Non-negative integer count of high severity findings." },
        medium: { type: "integer", description: "Non-negative integer count of medium severity findings." },
        low: { type: "integer", description: "Non-negative integer count of low severity findings." },
        info: { type: "integer", description: "Non-negative integer count of informational findings." },
      },
    },
    domainCoverageScore: {
      type: "integer",
      description: "Overall methodology control coverage percentage as an integer between 0 and 100 inclusive.",
    },
    privateFindings: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        required: ["id", "severity", "domain", "title", "location", "description", "remediation"],
        properties: {
          id: { type: "string" },
          severity: { type: "string", enum: ["critical", "high", "medium", "low", "info"] },
          domain: { type: "string" },
          title: { type: "string" },
          location: { type: "string" },
          description: { type: "string" },
          remediation: { type: "string" },
        },
      },
    },
  },
} as const;

const GEMINI_EVALUATION_JSON_SCHEMA = {
  type: "object",
  required: ["severityCounts", "domainCoverageScore", "privateFindings"],
  properties: {
    severityCounts: {
      type: "object",
      required: ["critical", "high", "medium", "low", "info"],
      properties: {
        critical: { type: "integer" },
        high: { type: "integer" },
        medium: { type: "integer" },
        low: { type: "integer" },
        info: { type: "integer" },
      },
    },
    domainCoverageScore: { type: "integer" },
    privateFindings: {
      type: "array",
      items: {
        type: "object",
        required: ["id", "severity", "domain", "title", "location", "description", "remediation"],
        properties: {
          id: { type: "string" },
          severity: { type: "string", enum: ["critical", "high", "medium", "low", "info"] },
          domain: { type: "string" },
          title: { type: "string" },
          location: { type: "string" },
          description: { type: "string" },
          remediation: { type: "string" },
        },
      },
    },
  },
} as const;

export function buildProviderRequestPayload(params: {
  model: ApprovedModelSpec;
  systemPrompt: string;
  assessmentPrompt: string;
}): { bodyJson: string; extraHeaders: Array<[string, string]> } {
  const { model, systemPrompt, assessmentPrompt } = params;
  if (model.provider === "google") {
    return {
      extraHeaders: [],
      bodyJson: JSON.stringify({
        systemInstruction: { parts: [{ text: systemPrompt }] },
        contents: [{ role: "user", parts: [{ text: assessmentPrompt }] }],
        generationConfig: {
          responseMimeType: "application/json",
          responseJsonSchema: GEMINI_EVALUATION_JSON_SCHEMA,
          maxOutputTokens: 65536,
          temperature: 0,
        },
      }),
    };
  }
  if (model.provider === "anthropic") {
    const outputConfig: Record<string, unknown> = {
      format: {
        type: "json_schema",
        schema: ANTHROPIC_EVALUATION_JSON_SCHEMA,
      },
    };
    if (model.providerEffort) {
      outputConfig.effort = model.providerEffort;
    }
    return {
      extraHeaders: [["anthropic-version", ANTHROPIC_API_VERSION]],
      bodyJson: JSON.stringify({
        model: model.providerModelId,
        max_tokens: 128000,
        stream: true,
        system: systemPrompt,
        output_config: outputConfig,
        messages: [{ role: "user", content: assessmentPrompt }],
      }),
    };
  }
  return {
    extraHeaders: [],
    bodyJson: JSON.stringify({
      model: model.providerModelId,
      temperature: 0,
      instructions: systemPrompt,
      input: assessmentPrompt,
    }),
  };
}

function parseAnthropicSseText(sseText: string): {
  text: string;
  usage: { inputTokens: number; outputTokens: number; totalTokens: number } | null;
} {
  const textChunks: string[] = [];
  let inputTokens: number | undefined;
  let outputTokens: number | undefined;
  let stopReason: string | undefined;

  for (const rawLine of sseText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith("data:")) continue;
    const dataStr = line.slice("data:".length).trim();
    if (!dataStr || dataStr === "[DONE]") continue;
    const event = JSON.parse(dataStr) as {
      type?: string;
      message?: {
        usage?: {
          input_tokens?: number;
          output_tokens?: number;
          cache_creation_input_tokens?: number;
          cache_read_input_tokens?: number;
        };
      };
      delta?: { type?: string; text?: string; stop_reason?: string };
      usage?: { input_tokens?: number; output_tokens?: number };
      error?: { type?: string; message?: string };
    };
    if (event.type === "error") {
      throw new Error(
        `Provider "anthropic" stream error (${event.error?.type ?? "stream_error"}): ${event.error?.message ?? "Unknown"}`,
      );
    }
    if (event.type === "message_start" && event.message?.usage) {
      const u = event.message.usage;
      if (typeof u.input_tokens === "number") {
        inputTokens =
          u.input_tokens +
          (u.cache_creation_input_tokens ?? 0) +
          (u.cache_read_input_tokens ?? 0);
      }
      if (typeof u.output_tokens === "number") {
        outputTokens = u.output_tokens;
      }
    } else if (
      event.type === "content_block_delta" &&
      event.delta?.type === "text_delta" &&
      typeof event.delta.text === "string"
    ) {
      textChunks.push(event.delta.text);
    } else if (event.type === "message_delta") {
      if (typeof event.delta?.stop_reason === "string") stopReason = event.delta.stop_reason;
      if (typeof event.usage?.input_tokens === "number") inputTokens = event.usage.input_tokens;
      if (typeof event.usage?.output_tokens === "number") outputTokens = event.usage.output_tokens;
    }
  }

  if (stopReason === "schema_enforcement_failed") {
    throw new Error('Provider "anthropic" stopped with "schema_enforcement_failed" while producing attestation JSON.');
  }
  const text = textChunks.join("").trim();
  if (!text) {
    throw new Error('Unable to extract structured JSON response from provider "anthropic" SSE stream.');
  }
  const usage =
    inputTokens !== undefined && outputTokens !== undefined
      ? { inputTokens, outputTokens, totalTokens: inputTokens + outputTokens }
      : null;
  return { text, usage };
}

/**
 * Universal Proxy-Mode TLS 1.3 zkTLS Evaluator (`23Sec V1.0`).
 * Works identically on GitHub, GitLab, Bitbucket, Azure DevOps, Jenkins, and self-hosted Git:
 * - Connects to the pinned official LLM provider through 23Security's blind TLSNotary verifier
 * - Redacts BYOK API keys, repository source code, and privateFindings from the verifier
 * - Proves `SHA256(redacted_snapshot || blinder)` (`PlaintextHash`) + verbatim system prompt + scores + `input_tokens`
 */
export class ZkTlsProverEvaluator implements ModelEvaluator {
  constructor(
    private readonly options: {
      env?: Record<string, string | undefined>;
      proverBin?: string;
      proverInvoker?: (
        proverBin: string,
        input: ZkTlsProverInvocationInput,
      ) => Promise<ZkTlsProverInvocationResult>;
      providerPort?: number;
      customRootCaPem?: string;
      tlsVersion?: "1.3" | "1.2";
    } = {},
  ) {}

  async evaluate(params: {
    model: ApprovedModelSpec;
    profiles: readonly TestingProfile[];
    snapshot: RepoSnapshot | GitRepoSnapshot;
    apiKey: string;
    sessionTicket?: string;
    verifierWsUrl?: string;
    sandboxTranscriptBody?: string;
  }): Promise<ModelEvaluationResult> {
    const { model, profiles, snapshot, apiKey, sessionTicket, verifierWsUrl, sandboxTranscriptBody } = params;
    const trimmedApiKey = apiKey?.trim() ?? "";
    if (!trimmedApiKey) {
      throw new Error(`Missing BYOK API key environment variable "${model.apiKeyEnvVar}" for "${model.modelId}".`);
    }
    if (!sessionTicket || !verifierWsUrl) {
      throw new Error(
        `Missing zkTLS session ticket or verifier WebSocket URL for model "${model.modelId}". Ensure pre-flight succeeded.`,
      );
    }
    if (!("commitSha" in snapshot) || !("treeSha" in snapshot)) {
      throw new Error(
        "ZkTlsProverEvaluator requires a committed GitRepoSnapshot from readGitTreeReadOnly() (commitSha + treeSha).",
      );
    }

    const systemPrompt = buildSystemPrompt(profiles);
    const assessmentPrompt = buildGitLockedAssessmentPrompt({
      profiles,
      snapshot,
      sandboxTranscriptBody,
    });
    const { bodyJson, extraHeaders } = buildProviderRequestPayload({
      model,
      systemPrompt,
      assessmentPrompt,
    });

    const proverBin = this.options.proverBin ?? resolveZkTlsProverBinary(this.options.env ?? process.env);
    const invoke = this.options.proverInvoker ?? invokeZkTlsProverBinary;

    const result = await invoke(proverBin, {
      verifierWsUrl,
      sessionTicket,
      model,
      apiKey: trimmedApiKey,
      extraHeaders,
      requestBody: bodyJson,
      commitSha: snapshot.commitSha,
      treeSha: snapshot.treeSha,
      ...(this.options.providerPort ? { providerPort: this.options.providerPort } : {}),
      ...(this.options.customRootCaPem ? { customRootCaPem: this.options.customRootCaPem } : {}),
      tlsVersion: this.options.tlsVersion ?? "1.3",
    });

    let rawText: string;
    let usage: { inputTokens: number; outputTokens: number; totalTokens: number };
    const ct = result.responseContentType.toLowerCase();
    if (model.provider === "anthropic" && ct.includes("text/event-stream")) {
      const parsedSse = parseAnthropicSseText(result.responseBody);
      rawText = parsedSse.text;
      usage = parsedSse.usage ?? result.receipt.payload.tokenUsage;
    } else {
      const body = JSON.parse(result.responseBody) as Record<string, unknown>;
      rawText = extractProviderText(model.provider, body);
      usage = result.receipt.payload.tokenUsage;
    }

    const parsedJson = parseProviderJson(rawText);
    const rawEval = ModelRawEvaluationSchema.parse({
      severityCounts: result.receipt.payload.severityCounts,
      domainCoverageScore: result.receipt.payload.domainCoverageScore,
      tokenUsage: usage,
      privateFindings: parsedJson.privateFindings ?? [],
    });

    return {
      ...rawEval,
      zktlsReceipt: result.receipt,
      snapshotOpening: result.opening,
    };
  }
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
    const trimmedApiKey = apiKey?.trim() ?? "";
    if (trimmedApiKey.length === 0) {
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
      "Return ONLY valid JSON matching this exact structure (no markdown fences or commentary):",
      '{"severityCounts":{"critical":0,"high":0,"medium":0,"low":0,"info":0},"domainCoverageScore":95,"privateFindings":[{"id":"F-001","severity":"critical|high|medium|low|info","domain":"Control Domain","title":"Short title","location":"path/to/file:line","description":"Concise security analysis","remediation":"Concrete remediation"}]}',
      "Ensure severityCounts counts match privateFindings accurately and domainCoverageScore is an integer from 0 to 100.",
    ].join("\n");

    let response: Response;
    if (model.provider === "google") {
      response = await fetch(endpoint.toString(), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": trimmedApiKey,
        },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: systemPrompt }] },
          contents: [{ role: "user", parts: [{ text: assessmentPrompt }] }],
          generationConfig: {
            responseMimeType: "application/json",
            responseJsonSchema: GEMINI_EVALUATION_JSON_SCHEMA,
            maxOutputTokens: 65536,
            temperature: 0,
          },
        }),
      });
    } else if (model.provider === "anthropic") {
      const outputConfig: Record<string, unknown> = {
        format: {
          type: "json_schema",
          schema: ANTHROPIC_EVALUATION_JSON_SCHEMA,
        },
      };
      if (model.providerEffort) {
        outputConfig.effort = model.providerEffort;
      }

      response = await fetch(endpoint.toString(), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": trimmedApiKey,
          "anthropic-version": ANTHROPIC_API_VERSION,
        },
        body: JSON.stringify({
          model: model.providerModelId,
          max_tokens: 128000,
          stream: true,
          system: systemPrompt,
          output_config: outputConfig,
          messages: [{ role: "user", content: assessmentPrompt }],
        }),
      });
    } else {
      response = await fetch(endpoint.toString(), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${trimmedApiKey}`,
        },
        body: JSON.stringify({
          model: model.providerModelId,
          temperature: 0,
          instructions: systemPrompt,
          input: assessmentPrompt,
        }),
      });
    }

    if (!response.ok) {
      const safeDetail = await extractSafeProviderError(response);
      throw new Error(
        `Provider "${model.provider}" returned HTTP ${response.status} for model "${model.modelId}"${safeDetail ? `: ${safeDetail}` : "."}`,
      );
    }

    let rawText: string;
    let usage: { inputTokens: number; outputTokens: number; totalTokens: number };

    const contentType = response.headers.get("content-type")?.toLowerCase() ?? "";
    if (model.provider === "anthropic" && contentType.includes("text/event-stream")) {
      const streamed = await readAnthropicEventStream(response);
      rawText = streamed.text;
      usage = streamed.usage ?? approximateTokenUsage(assessmentPrompt.length, rawText.length);
    } else {
      const body = (await response.json()) as Record<string, unknown>;
      rawText = extractProviderText(model.provider, body);
      usage = extractTokenUsage(model.provider, body, assessmentPrompt.length, rawText.length);
    }

    const parsedJson = parseProviderJson(rawText);

    return ModelRawEvaluationSchema.parse({
      severityCounts: parsedJson.severityCounts,
      domainCoverageScore: parsedJson.domainCoverageScore,
      tokenUsage: usage,
      privateFindings: parsedJson.privateFindings ?? [],
    });
  }
}

async function extractSafeProviderError(response: Response): Promise<string> {
  try {
    const text = (await response.text()).trim();
    if (!text) return "";
    try {
      const parsed = JSON.parse(text) as {
        error?: { type?: unknown; message?: unknown; status?: unknown };
        message?: unknown;
      };
      const errType = typeof parsed.error?.type === "string"
        ? parsed.error.type
        : typeof parsed.error?.status === "string"
          ? parsed.error.status
          : "";
      const errMsg = typeof parsed.error?.message === "string"
        ? parsed.error.message
        : typeof parsed.message === "string"
          ? parsed.message
          : "";
      const combined = [errType, errMsg].filter(Boolean).join(" - ").replace(/\s+/g, " ").trim();
      if (combined) return combined.slice(0, 300);
    } catch {
      // Non-JSON error response; return sanitized snippet
    }
    return text.replace(/\s+/g, " ").slice(0, 200);
  } catch {
    return "";
  }
}

interface StreamedAnthropicResult {
  text: string;
  usage: { inputTokens: number; outputTokens: number; totalTokens: number } | null;
}

async function readAnthropicEventStream(response: Response): Promise<StreamedAnthropicResult> {
  const reader = response.body?.getReader();
  if (!reader) {
    throw new Error('Anthropic streaming response did not include a readable body.');
  }

  const decoder = new TextDecoder("utf-8");
  let buffer = "";
  const textChunks: string[] = [];
  let inputTokens: number | undefined;
  let outputTokens: number | undefined;
  let stopReason: string | undefined;

  const processLine = (rawLine: string): void => {
    const line = rawLine.trim();
    if (!line.startsWith("data:")) return;
    const dataStr = line.slice("data:".length).trim();
    if (!dataStr || dataStr === "[DONE]") return;

    const event = JSON.parse(dataStr) as {
      type?: string;
      message?: {
        usage?: {
          input_tokens?: number;
          output_tokens?: number;
          cache_creation_input_tokens?: number;
          cache_read_input_tokens?: number;
        };
      };
      delta?: {
        type?: string;
        text?: string;
        stop_reason?: string;
      };
      usage?: {
        input_tokens?: number;
        output_tokens?: number;
      };
      error?: {
        type?: string;
        message?: string;
      };
    };

    if (event.type === "error") {
      const errType = event.error?.type ?? "stream_error";
      const errMsg = event.error?.message ?? "Unknown Anthropic stream error";
      throw new Error(`Provider "anthropic" stream error (${errType}): ${errMsg}`);
    }

    if (event.type === "message_start" && event.message?.usage) {
      const u = event.message.usage;
      if (typeof u.input_tokens === "number") {
        inputTokens =
          u.input_tokens +
          (typeof u.cache_creation_input_tokens === "number" ? u.cache_creation_input_tokens : 0) +
          (typeof u.cache_read_input_tokens === "number" ? u.cache_read_input_tokens : 0);
      }
      if (typeof u.output_tokens === "number") {
        outputTokens = u.output_tokens;
      }
    } else if (event.type === "content_block_delta" && event.delta?.type === "text_delta" && typeof event.delta.text === "string") {
      textChunks.push(event.delta.text);
    } else if (event.type === "message_delta") {
      if (typeof event.delta?.stop_reason === "string") {
        stopReason = event.delta.stop_reason;
      }
      if (typeof event.usage?.input_tokens === "number") {
        inputTokens = event.usage.input_tokens;
      }
      if (typeof event.usage?.output_tokens === "number") {
        outputTokens = event.usage.output_tokens;
      }
    }
  };

  while (true) {
    const { done, value } = await reader.read();
    if (value) {
      buffer += decoder.decode(value, { stream: !done });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? "";
      for (const line of lines) {
        processLine(line);
      }
    }
    if (done) {
      buffer += decoder.decode();
      if (buffer.trim().length > 0) {
        for (const line of buffer.split(/\r?\n/)) {
          processLine(line);
        }
      }
      break;
    }
  }

  if (stopReason === "schema_enforcement_failed") {
    throw new Error('Provider "anthropic" stopped with "schema_enforcement_failed" while producing attestation JSON.');
  }

  const text = textChunks.join("").trim();
  if (!text) {
    const details = [
      stopReason ? `stop_reason=${stopReason}` : "",
      inputTokens !== undefined ? `input_tokens=${inputTokens}` : "",
      outputTokens !== undefined ? `output_tokens=${outputTokens}` : "",
    ]
      .filter(Boolean)
      .join(", ");
    throw new Error(
      `Unable to extract structured JSON response from provider "anthropic" stream${details ? ` (${details})` : ""}.`,
    );
  }

  const usage =
    inputTokens !== undefined && outputTokens !== undefined
      ? { inputTokens, outputTokens, totalTokens: inputTokens + outputTokens }
      : null;

  return { text, usage };
}

function parseProviderJson(rawText: string): Record<string, unknown> {
  const trimmed = rawText.trim();
  const fencedMatch = trimmed.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  const candidate = fencedMatch ? fencedMatch[1].trim() : trimmed;
  return JSON.parse(candidate) as Record<string, unknown>;
}

function extractProviderText(provider: ApprovedModelSpec["provider"], body: Record<string, unknown>): string {
  if (provider === "google") {
    const candidates = body.candidates as
      | Array<{ content?: { parts?: Array<{ text?: string; thought?: boolean }> } }>
      | undefined;
    const parts = candidates?.[0]?.content?.parts ?? [];
    const primary =
      parts.find((p) => p.thought !== true && typeof p.text === "string" && p.text.trim().length > 0) ??
      parts.find((p) => typeof p.text === "string" && p.text.trim().length > 0);
    if (primary?.text) return primary.text;
  }
  if (provider === "anthropic") {
    if (body.stop_reason === "schema_enforcement_failed") {
      throw new Error('Provider "anthropic" stopped with "schema_enforcement_failed" while producing attestation JSON.');
    }
    const content = body.content as Array<{ type?: string; text?: string }> | undefined;
    const textBlock =
      content?.find((block) => block.type === "text" && typeof block.text === "string" && block.text.trim().length > 0) ??
      content?.find((block) => typeof block.text === "string" && block.text.trim().length > 0);
    if (textBlock?.text) return textBlock.text;
  }
  const outputText = body.output_text;
  if (typeof outputText === "string") return outputText;
  throw new Error(`Unable to extract structured JSON response from provider "${provider}".`);
}

function approximateTokenUsage(
  inputChars: number,
  outputChars: number,
): { inputTokens: number; outputTokens: number; totalTokens: number } {
  const approxIn = Math.ceil(inputChars / 4);
  const approxOut = Math.ceil(outputChars / 4);
  return { inputTokens: approxIn, outputTokens: approxOut, totalTokens: approxIn + approxOut };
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
  const usage = body.usage as {
    input_tokens?: number;
    output_tokens?: number;
    total_tokens?: number;
    cache_creation_input_tokens?: number;
    cache_read_input_tokens?: number;
  } | undefined;
  if (usage?.input_tokens !== undefined && usage?.output_tokens !== undefined) {
    const totalInput =
      usage.input_tokens +
      (usage.cache_creation_input_tokens ?? 0) +
      (usage.cache_read_input_tokens ?? 0);
    return {
      inputTokens: totalInput,
      outputTokens: usage.output_tokens,
      totalTokens: usage.total_tokens ?? totalInput + usage.output_tokens,
    };
  }
  return approximateTokenUsage(inputChars, outputChars);
}

export interface RunAttestationOptions {
  companySlug: string;
  repositoryId: string;
  repository?: string;
  scmProvider?: ScmProvider;
  commitSha: string;
  treeSha?: string;
  profileIds: readonly string[];
  modelIds: readonly string[];
  snapshot: RepoSnapshot | GitRepoSnapshot;
  env: Record<string, string | undefined>;
  evaluator?: ModelEvaluator;
  mode?: "zktls" | "github_oidc";
  verifierWsUrl?: string;
  sessionTickets?: Readonly<Record<string, string>>;
  allowLocalDryRun?: boolean;
  /** Optional credit reservation ID returned by /preflight so /submit captures or releases it cleanly. */
  reservationId?: string;
  /** Optional sanitized offline sandbox metadata + redacted transcript body for LLM tool context. */
  sandboxMetadata?: SanitizedSandboxMetadataPayload;
  sandboxTranscriptBody?: string;
  /** Optional full local sandbox execution output for rendering inside private compliance-report.md (never sent to 23Security). */
  sandboxOutput?: SandboxExecutionOutput;
  /** Optional sanitized crypto-sealed evidence vault summary bound into the run payload. */
  evidenceVaultMetadata?: SanitizedEvidenceVaultMetadataPayload;
  /** Consistency & early fail-out thresholds (defaults enforced for non-dry-run runs). */
  consistencyOptions?: ConsistencyValidationOptions;
  /**
   * Pipeline verification dry-run mode: skips all BYOK LLM calls and zkTLS sessions,
   * requires no API keys, emits deterministic 0-token stub results, and marks the run
   * as `dryRun: true` (recorded in Portal Runs list only, never publishable publicly).
   */
  dryRun?: boolean;
}

export interface DualChannelRunOutput {
  /** Strictly sanitized payload (zero code, zero file paths, zero vulnerability details). */
  sanitizedPayload: SanitizedRunPayload;
  /** Verified zkTLS receipts signed by `23sec-zktls-verifier` (one per model in unified zkTLS mode). */
  zktlsReceipts: SignedZkTlsReceipt[];
  /** Private TLSNotary snapshot openings kept EXCLUSIVELY in customer artifacts for `<1s` auditor verification. */
  snapshotOpenings: SnapshotCommitmentOpening[];
  /** Detailed Markdown report kept EXCLUSIVELY inside the customer's CI artifact — NEVER transmitted to 23Security. */
  privateComplianceReportMarkdown: string;
  /** SARIF 2.1.0 findings report kept EXCLUSIVELY inside the customer's CI artifact — NEVER transmitted to 23Security. */
  privateComplianceReportSarif: string;
}

export async function executeAttestationRun(options: RunAttestationOptions): Promise<DualChannelRunOutput> {
  const isDryRun = Boolean(options.dryRun);
  const mode = options.mode ?? (options.sessionTickets || isDryRun ? "zktls" : "github_oidc");
  assertUntamperedRunnerEnvironment({
    env: options.env,
    allowLocalDryRun: options.allowLocalDryRun,
    mode,
  });

  if (options.profileIds.length === 0) {
    throw new Error("At least one testing profile must be selected.");
  }
  if (options.modelIds.length === 0) {
    throw new Error("At least one approved V1.0 model must be selected.");
  }

  const evaluator = isDryRun ? new DryRunNoOpEvaluator() : options.evaluator;
  if (!evaluator) {
    throw new Error("Missing ModelEvaluator for non-dry-run attestation execution.");
  }

  const profiles = options.profileIds.map((id) => getTestingProfile(id));
  const avgRigor = profiles.reduce((acc, p) => acc + p.rigorWeight, 0) / profiles.length;
  const profileRefs = profiles.map((p) => ({
    profileId: p.id,
    version: p.version,
    promptDigest: computePromptDigest(p),
  }));

  const resolvedModelIds: ApprovedModelId[] = options.modelIds.every((id) => isApprovedModelId(id))
    ? Array.from(new Set(options.modelIds as readonly ApprovedModelId[]))
    : resolveModelInputs(options.modelIds);
  const modelSpecs = resolvedModelIds.map((id) => resolveRuntimeModelSpec(id, options.env));
  const sanitizedResults: SanitizedModelAttestation[] = [];
  const zktlsReceipts: SignedZkTlsReceipt[] = [];
  const snapshotOpenings: SnapshotCommitmentOpening[] = [];
  const privateSections: string[] = [];
  const sarifRuns: Array<Record<string, unknown>> = [];

  // Execute each approved model strictly independently (or no-op deterministically in dry_run mode)
  // Fail out early after ANY single model fails global score consistency checks before spending tokens on subsequent models.
  for (const spec of modelSpecs) {
    const apiKey = isDryRun
      ? ""
      : options.env[spec.apiKeyEnvVar] ?? (options.allowLocalDryRun ? "local-dry-run-key" : "");
    const rawEval = await evaluator.evaluate({
      model: spec,
      profiles,
      snapshot: options.snapshot,
      apiKey,
      sessionTicket: isDryRun ? undefined : options.sessionTickets?.[spec.modelId],
      verifierWsUrl: isDryRun ? undefined : options.verifierWsUrl,
      sandboxTranscriptBody: isDryRun ? undefined : options.sandboxTranscriptBody,
    });

    if (!isDryRun) {
      validateModelEvaluationConsistency({
        modelId: spec.modelId,
        severityCounts: rawEval.severityCounts,
        domainCoverageScore: rawEval.domainCoverageScore,
        tokenUsage: rawEval.tokenUsage,
        privateFindings: rawEval.privateFindings,
        filesAnalyzed: options.snapshot.filesAnalyzed,
        receiptCounts: rawEval.zktlsReceipt?.payload.severityCounts,
        receiptDomainCoverageScore: rawEval.zktlsReceipt?.payload.domainCoverageScore,
        options: options.consistencyOptions,
      });
    }

    if (!isDryRun && rawEval.zktlsReceipt) {
      zktlsReceipts.push(rawEval.zktlsReceipt);
    }
    if (!isDryRun && rawEval.snapshotOpening) {
      snapshotOpenings.push(rawEval.snapshotOpening);
    }

    const computed = isDryRun
      ? { score: 0, maxScore: 950 as const, grade: "F" as const }
      : compute23SecScore({
          severityCounts: rawEval.severityCounts,
          domainCoverageScore: rawEval.domainCoverageScore,
          averageRigorWeight: avgRigor,
        });

    const severityCounts = isDryRun
      ? { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
      : rawEval.severityCounts;
    const domainCoverageScore = isDryRun ? 0 : rawEval.domainCoverageScore;
    const tokenUsage = isDryRun
      ? { inputTokens: 0, outputTokens: 0, totalTokens: 0 }
      : rawEval.tokenUsage;

    sanitizedResults.push({
      schemaVersion: "23sec.attestation.v1",
      scoreIdentifier: spec.scoreIdentifier,
      modelId: spec.modelId,
      score: computed.score,
      maxScore: computed.maxScore,
      grade: computed.grade,
      severityCounts,
      domainCoverageScore,
      tokenUsage,
      evaluatedAt: new Date().toISOString(),
    });

    privateSections.push(
      isDryRun
        ? [
            `## Dry Run — ${spec.scoreIdentifier} (\`${spec.modelId}\`)`,
            "_AI evaluation skipped (`dry_run: true`). 0 BYOK LLM tokens spent; no findings generated._",
            "",
          ].join("\n")
        : renderPrivateModelSection(spec, computed.score, computed.grade, rawEval),
    );
    sarifRuns.push(buildSarifRunForModel(spec, rawEval, isDryRun));
  }

  if (!isDryRun) {
    validateCrossModelGlobalConsistency({
      expectedModelCount: modelSpecs.length,
      results: sanitizedResults,
      options: options.consistencyOptions,
    });
  }

  const resolvedTreeSha =
    options.treeSha ?? ("treeSha" in options.snapshot ? options.snapshot.treeSha : undefined);
  const firstReceipt = zktlsReceipts[0];
  const fileManifestSha256 =
    "fileManifestSha256" in options.snapshot ? options.snapshot.fileManifestSha256 : undefined;

  const isZkTls = !isDryRun && zktlsReceipts.length > 0;
  const sanitizedPayload = validateSanitizedRunPayload({
    schemaVersion: isZkTls || isDryRun ? "23sec.run.v2" : "23sec.run.v1",
    ...(isDryRun
      ? { attestationMode: "dry_run" as const, dryRun: true }
      : isZkTls
        ? { attestationMode: "zktls_git_lock" as const }
        : {}),
    ...(options.reservationId ? { reservationId: options.reservationId } : {}),
    ...(options.scmProvider ? { scmProvider: options.scmProvider } : {}),
    ...(options.repository ? { repository: options.repository } : {}),
    companySlug: options.companySlug,
    repositoryId: options.repositoryId,
    commitSha: options.commitSha,
    ...(resolvedTreeSha ? { treeSha: resolvedTreeSha } : {}),
    ...(isZkTls && firstReceipt && resolvedTreeSha
      ? {
          git: {
            commitSha: options.commitSha,
            treeSha: resolvedTreeSha,
            snapshotCommitment: firstReceipt.payload.snapshotCommitment,
            snapshotByteLength: firstReceipt.payload.snapshotByteLength,
            ...(fileManifestSha256 ? { fileManifestSha256 } : {}),
          },
        }
      : {}),
    ...(options.sandboxMetadata && options.sandboxMetadata.toolsExecuted.length > 0
      ? { sandbox: options.sandboxMetadata }
      : {}),
    ...(options.evidenceVaultMetadata ? { evidenceVault: options.evidenceVaultMetadata } : {}),
    actionVersion: ACTION_VERSION,
    profiles: profileRefs,
    scopeStats: {
      filesAnalyzed: options.snapshot.filesAnalyzed,
      totalBytesAnalyzed: options.snapshot.totalBytesAnalyzed,
    },
    modelResults: sanitizedResults,
  });

  const privateComplianceReportMarkdown = [
    isDryRun
      ? `# 23Security Dry-Run Pipeline Report — ${options.companySlug}`
      : `# 23Security Private Compliance Report — ${options.companySlug}`,
    "",
    ...(isDryRun
      ? [
          "> **DRY RUN — AI EVALUATION & ZKTLS SKIPPED (0 BYOK TOKENS SPENT, 0 CREDITS CONSUMED).**",
          "> This run verifies CI authentication, repository binding, read-only Git snapshotting, local artifact upload, and Portal Runs list delivery.",
          "> Dry-run runs are NOT cryptographically attested and can NEVER be published to your public Trust Page or Leaderboard.",
        ]
      : [
          "> **CONFIDENTIAL — CUSTOMER CI ARTIFACT ONLY.**",
          "> Detailed findings below NEVER leave your runner and are NEVER sent to `api.23security.io` or `23Security.io`.",
          "> Approving publication in your 23Security Portal publishes ONLY the sanitized post-quantum ML-DSA-87 signed 23Sec scores and severity tallies.",
        ]),
    "",
    `- **Repository:** \`${options.repository ?? options.repositoryId}\``,
    `- **Commit SHA:** \`${options.commitSha}\``,
    ...(resolvedTreeSha ? [`- **Git Tree SHA:** \`${resolvedTreeSha}\``] : []),
    `- **Attestation Mode:** \`${isDryRun ? "dry_run (AI no-op)" : isZkTls ? "zktls_git_lock (Proxy-Mode TLS 1.3)" : "github_oidc_v1"}\``,
    `- **Action Version:** \`${ACTION_VERSION}\``,
    `- **Testing Profiles:** ${profiles.map((p) => `${p.name} (\`${p.id}@v${p.version}\`)`).join(", ")}`,
    `- **Files Analyzed (Read-Only):** ${options.snapshot.filesAnalyzed} (${options.snapshot.totalBytesAnalyzed} bytes)`,
    "",
    isDryRun ? "## Selected Models (AI Evaluation Skipped)" : "## Independent 23Sec Model Scores",
    "",
    ...(isDryRun
      ? [
          "| Score Identifier | Model | Execution | Tokens |",
          "| :--- | :--- | :---: | ---: |",
          ...sanitizedResults.map(
            (r) => `| \`${r.scoreIdentifier}\` | \`${r.modelId}\` | **Dry Run (no-op)** | 0 |`,
          ),
        ]
      : [
          "| Score Identifier | Model | Score (0–950) | Grade | Critical | High | Medium | Low | Info |",
          "| :--- | :--- | ---: | :---: | ---: | ---: | ---: | ---: | ---: |",
          ...sanitizedResults.map(
            (r) =>
              `| \`${r.scoreIdentifier}\` | \`${r.modelId}\` | **${r.score}** | **${r.grade}** | ${r.severityCounts.critical} | ${r.severityCounts.high} | ${r.severityCounts.medium} | ${r.severityCounts.low} | ${r.severityCounts.info} |`,
          ),
        ]),
    "",
    ...renderPrivateSandboxSection(options.sandboxOutput),
    ...privateSections,
  ].join("\n");

  const privateComplianceReportSarif = `${JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: sarifRuns,
    },
    null,
    2,
  )}\n`;

  return {
    sanitizedPayload,
    zktlsReceipts,
    snapshotOpenings,
    privateComplianceReportMarkdown,
    privateComplianceReportSarif,
  };
}

function severityToSarifLevel(severity: PrivateFinding["severity"]): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function parseFindingLocation(location: string): { uri: string; startLine?: number } {
  const match = /^([^:]+):(\d+)/.exec(location.trim());
  if (match) {
    const line = Number.parseInt(match[2]!, 10);
    return {
      uri: match[1]!.replace(/^\/+/, ""),
      ...(Number.isFinite(line) && line >= 1 ? { startLine: line } : {}),
    };
  }
  return { uri: location.trim().replace(/^\/+/, "") || "repository" };
}

function buildSarifRunForModel(
  spec: ApprovedModelSpec,
  raw: ModelRawEvaluation,
  isDryRun = false,
): Record<string, unknown> {
  return {
    tool: {
      driver: {
        name: `23Security (${spec.scoreIdentifier})`,
        version: ACTION_VERSION,
        informationUri: "https://23security.io/profiles",
        rules: raw.privateFindings.map((f) => ({
          id: f.id,
          name: f.domain.replace(/[^A-Za-z0-9]/g, "") || f.id,
          shortDescription: { text: f.title },
          fullDescription: { text: f.description },
          help: { text: f.remediation },
          properties: { severity: f.severity, domain: f.domain, modelId: spec.modelId },
        })),
      },
    },
    ...(isDryRun ? { properties: { dryRun: true, aiEvaluationSkipped: true } } : {}),
    results: raw.privateFindings.map((f) => {
      const loc = parseFindingLocation(f.location);
      return {
        ruleId: f.id,
        level: severityToSarifLevel(f.severity),
        message: { text: `${f.title} — ${f.description}\n\nRemediation: ${f.remediation}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: loc.uri },
              ...(loc.startLine ? { region: { startLine: loc.startLine } } : {}),
            },
          },
        ],
      };
    }),
  };
}

function renderPrivateSandboxSection(sandboxOutput?: SandboxExecutionOutput): string[] {
  if (!sandboxOutput) return [];
  const lines: string[] = [
    "## Offline Sandbox Execution (Scanners, Repo Tests & LLM PoC Checks)",
    "",
  ];
  if (sandboxOutput.metadata.vulnDbDigest) {
    lines.push(`- **Offline Vulnerability DB Digest:** \`${sandboxOutput.metadata.vulnDbDigest}\``);
  }
  if (sandboxOutput.metadata.toolTranscriptCommitment) {
    lines.push(`- **Transcript Commitment:** \`${sandboxOutput.metadata.toolTranscriptCommitment}\``);
  }
  if (sandboxOutput.dependencyHydration?.method) {
    lines.push(
      `- **Dependency Hydration:** \`${sandboxOutput.dependencyHydration.method}\` (${sandboxOutput.dependencyHydration.hydrated ? "ok" : "skipped"}${sandboxOutput.dependencyHydration.durationMs !== undefined ? `, ${sandboxOutput.dependencyHydration.durationMs}ms` : ""})${sandboxOutput.dependencyHydration.warning ? ` — ${sandboxOutput.dependencyHydration.warning}` : ""}`,
    );
  }
  if (sandboxOutput.results.length > 0) {
    lines.push(
      `- **Tests Passed / Failed:** ${sandboxOutput.metadata.testsPassed} passed · ${sandboxOutput.metadata.testsFailed} failed`,
      "",
      "| Tier | Tool | Command | Exit | Duration |",
      "| :--- | :--- | :--- | ---: | ---: |",
      ...sandboxOutput.results.map(
        (r) =>
          `| \`${r.tier}\` | \`${r.tool}\` | \`${r.command.replace(/\|/g, "\\|").slice(0, 120)}\` | \`${r.exitCode}\` | ${r.durationMs}ms |`,
      ),
      "",
    );
  } else {
    lines.push("_No sandbox scanners, tests, or PoC checks executed in this run._", "");
  }
  if (sandboxOutput.skippedNotices.length > 0) {
    lines.push(
      "**Skipped / Fallback Notices:**",
      ...sandboxOutput.skippedNotices.map((n) => `- \`[${n.tier}] ${n.tool}\`: ${n.reason}`),
      "",
    );
  }
  return lines;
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
  audience = "https://api.23security.io",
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

export interface PreflightCheckResult {
  status: number;
  ready: boolean;
  dryRun?: boolean;
  entitlementSource?: string;
  reservationId?: string;
  reservationExpiresAt?: string;
  githubRepository?: string;
  repository?: string;
  scmProvider?: ScmProvider;
  companySlug?: string;
  remainingCredits: number;
  companyOnboarded?: boolean;
  autoTopUpEnabled?: boolean;
  autoTopUpTriggered?: boolean;
  verifierWsUrl?: string;
  sessionTickets?: Record<string, string>;
  subscription?: {
    cadence: string;
    status: string;
    creditsPerCycle: number;
    currentPeriodEnd?: string | null;
  } | null;
  error?: string;
  checkoutUrl?: string;
  unsupportedEndpoint?: boolean;
}

/**
 * Verifies authentication (GitHub OIDC, GitLab OIDC, or scoped company run token),
 * repository binding, and available run credits against the 23Security platform BEFORE
 * invoking any BYOK LLM APIs — and mints single-use zkTLS session tickets when ready.
 */
export async function runPlatformPreflightCheck(options: {
  platformApiOrigin: string;
  oidcToken: string;
  companySlug: string;
  repositoryId: string;
  repository?: string;
  scmProvider?: ScmProvider;
  commitSha: string;
  treeSha?: string;
  models?: readonly string[];
  profileDigests?: readonly string[];
  systemPromptSha256?: string;
  dryRun?: boolean;
  fetchImpl?: typeof fetch;
}): Promise<PreflightCheckResult> {
  const fetchFn = options.fetchImpl ?? fetch;
  const res = await fetchFn(`${options.platformApiOrigin}/api/v1/attestations/preflight`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${options.oidcToken}`,
    },
    body: JSON.stringify({
      companySlug: options.companySlug,
      repositoryId: options.repositoryId,
      ...(options.repository ? { repository: options.repository } : {}),
      ...(options.scmProvider ? { scmProvider: options.scmProvider } : {}),
      commitSha: options.commitSha,
      ...(options.treeSha ? { treeSha: options.treeSha } : {}),
      ...(options.models ? { models: options.models } : {}),
      ...(options.profileDigests ? { profileDigests: options.profileDigests } : {}),
      ...(options.systemPromptSha256 ? { systemPromptSha256: options.systemPromptSha256 } : {}),
      ...(options.dryRun ? { dryRun: true } : {}),
    }),
  });

  // Graceful compatibility fallback if an older platform deployment has not yet rolled out /preflight
  if (res.status === 404 || res.status === 405) {
    return {
      status: res.status,
      ready: true,
      remainingCredits: 1,
      unsupportedEndpoint: true,
    };
  }

  let body: Record<string, unknown> = {};
  try {
    body = (await res.json()) as Record<string, unknown>;
  } catch {
    body = {};
  }

  if (res.status === 200) {
    return {
      status: 200,
      ready: body.ready !== false,
      dryRun: typeof body.dryRun === "boolean" ? body.dryRun : Boolean(options.dryRun),
      entitlementSource: typeof body.entitlementSource === "string" ? body.entitlementSource : undefined,
      reservationId: typeof body.reservationId === "string" ? body.reservationId : undefined,
      reservationExpiresAt: typeof body.reservationExpiresAt === "string" ? body.reservationExpiresAt : undefined,
      githubRepository: typeof body.githubRepository === "string" ? body.githubRepository : undefined,
      repository:
        typeof body.repository === "string"
          ? body.repository
          : typeof body.githubRepository === "string"
            ? body.githubRepository
            : undefined,
      scmProvider: typeof body.scmProvider === "string" ? (body.scmProvider as ScmProvider) : undefined,
      companySlug: typeof body.companySlug === "string" ? body.companySlug : options.companySlug,
      remainingCredits: typeof body.remainingCredits === "number" ? body.remainingCredits : 0,
      companyOnboarded: typeof body.companyOnboarded === "boolean" ? body.companyOnboarded : undefined,
      autoTopUpEnabled: typeof body.autoTopUpEnabled === "boolean" ? body.autoTopUpEnabled : undefined,
      autoTopUpTriggered: typeof body.autoTopUpTriggered === "boolean" ? body.autoTopUpTriggered : undefined,
      verifierWsUrl: typeof body.verifierWsUrl === "string" ? body.verifierWsUrl : undefined,
      sessionTickets:
        body.sessionTickets && typeof body.sessionTickets === "object"
          ? (body.sessionTickets as Record<string, string>)
          : undefined,
      subscription: (body.subscription as PreflightCheckResult["subscription"]) ?? null,
    };
  }

  if (res.status === 402) {
    return {
      status: 402,
      ready: false,
      githubRepository: typeof body.githubRepository === "string" ? body.githubRepository : undefined,
      companySlug: typeof body.companySlug === "string" ? body.companySlug : options.companySlug,
      remainingCredits: 0,
      companyOnboarded: typeof body.companyOnboarded === "boolean" ? body.companyOnboarded : undefined,
      autoTopUpEnabled: typeof body.autoTopUpEnabled === "boolean" ? body.autoTopUpEnabled : undefined,
      autoTopUpTriggered: typeof body.autoTopUpTriggered === "boolean" ? body.autoTopUpTriggered : undefined,
      subscription: (body.subscription as PreflightCheckResult["subscription"]) ?? null,
      error:
        typeof body.error === "string"
          ? body.error
          : "No unused 23Security run credits remain for this repository.",
      checkoutUrl:
        typeof body.checkoutUrl === "string"
          ? body.checkoutUrl
          : "https://buy.stripe.com/9B6bIU2F8aOl4rEazSfjG00",
    };
  }

  const errMsg =
    typeof body.error === "string"
      ? body.error
      : `23Security pre-flight check rejected (HTTP ${res.status}).`;
  throw new Error(`23Security pre-flight rejected (HTTP ${res.status}): ${errMsg}`);
}

export interface CreditReleaseResult {
  released: boolean;
  remainingCredits?: number;
  status: number;
  error?: string;
}

/**
 * Releases a credit reservation created during `/preflight` whenever a run fails out
 * early (inconsistent scores, sandbox failure, LLM outage, or submission rejection),
 * immediately returning the reserved credit to the company's pool.
 */
export async function releasePlatformCreditReservation(options: {
  platformApiOrigin: string;
  oidcToken: string;
  companySlug: string;
  reservationId: string;
  reason: string;
  fetchImpl?: typeof fetch;
}): Promise<CreditReleaseResult> {
  const fetchFn = options.fetchImpl ?? fetch;
  try {
    const res = await fetchFn(`${options.platformApiOrigin}/api/v1/attestations/preflight/release`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${options.oidcToken}`,
      },
      body: JSON.stringify({
        companySlug: options.companySlug,
        reservationId: options.reservationId,
        reason: options.reason.slice(0, 300),
      }),
    });
    const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    return {
      released: res.ok && body.released !== false,
      remainingCredits: typeof body.remainingCredits === "number" ? body.remainingCredits : undefined,
      status: res.status,
      ...(typeof body.error === "string" ? { error: body.error } : {}),
    };
  } catch (err) {
    return {
      released: false,
      status: 0,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export { APPROVED_MODELS };
