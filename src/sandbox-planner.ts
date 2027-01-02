import { z } from "zod";
import type { ApprovedModelSpec } from "./models.js";
import type { TestingProfile } from "./profiles.js";
import type { RepoSnapshot } from "./repo-reader.js";
import type { LlmSandboxPlan, SandboxCommandResult } from "./sandbox.js";

const ANTHROPIC_API_VERSION = "2026-10-21";

const LlmSandboxPlanSchema = z.object({
  commands: z
    .array(
      z.object({
        label: z.string().min(1).max(80),
        rationale: z.string().min(1).max(240),
        command: z.string().min(2).max(320),
      }),
    )
    .max(4)
    .default([]),
  nodeChecks: z
    .array(
      z.object({
        label: z.string().min(1).max(80),
        rationale: z.string().min(1).max(240),
        lang: z.enum(["mjs", "ts"]).optional(),
        code: z.string().min(10).max(3500),
      }),
    )
    .max(2)
    .default([]),
});

const GEMINI_SANDBOX_PLAN_JSON_SCHEMA = {
  type: "object",
  required: ["commands", "nodeChecks"],
  properties: {
    commands: {
      type: "array",
      items: {
        type: "object",
        required: ["label", "rationale", "command"],
        properties: {
          label: { type: "string" },
          rationale: { type: "string" },
          command: { type: "string" },
        },
      },
    },
    nodeChecks: {
      type: "array",
      items: {
        type: "object",
        required: ["label", "rationale", "lang", "code"],
        properties: {
          label: { type: "string" },
          rationale: { type: "string" },
          lang: { type: "string", enum: ["mjs", "ts"] },
          code: { type: "string" },
        },
      },
    },
  },
} as const;

const ANTHROPIC_SANDBOX_PLAN_JSON_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: ["commands", "nodeChecks"],
  properties: {
    commands: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        required: ["label", "rationale", "command"],
        properties: {
          label: { type: "string" },
          rationale: { type: "string" },
          command: { type: "string" },
        },
      },
    },
    nodeChecks: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        required: ["label", "rationale", "lang", "code"],
        properties: {
          label: { type: "string" },
          rationale: { type: "string" },
          lang: { type: "string", enum: ["mjs", "ts"] },
          code: { type: "string" },
        },
      },
    },
  },
} as const;

function buildPlannerPrompt(params: {
  profiles: readonly TestingProfile[];
  snapshot: RepoSnapshot;
  baselineResults: readonly SandboxCommandResult[];
  hasNodeModules: boolean;
}): { systemPrompt: string; userPrompt: string } {
  const { profiles, snapshot, baselineResults, hasNodeModules } = params;
  const systemPrompt = [
    "You are a read-only security engineer in Phase 1 (Sandbox Test & PoC Planning) of a 23Security V1.0 audit.",
    "Propose targeted, deterministic, offline security checks to execute inside an isolated, secretless sandbox directory containing ONLY the repository's committed Git tree.",
    "Return ONLY valid JSON matching { commands: [...], nodeChecks: [...] }.",
  ].join(" ");

  const fileList = snapshot.entries.map((e) => `- ${e.relativePath} (${e.bytes} bytes)`).join("\n");

  const baselineSummary =
    baselineResults.length > 0
      ? baselineResults
          .map(
            (r) =>
              `[${r.tier}] ${r.tool} (${r.command}) -> exit=${r.exitCode} (${r.durationMs}ms)\n${(r.stdout || r.stderr || "(no output)").slice(0, 1200)}`,
          )
          .join("\n\n")
      : "(No baseline scanner/test results yet.)";

  // Provide up to 48 KB of the prioritized snapshot so the LLM can write concrete, repo-specific probes
  const codeSnippets: string[] = [];
  let budget = 48_000;
  for (const entry of snapshot.entries) {
    if (budget <= 0) break;
    const chunk = `--- FILE: ${entry.relativePath} ---\n${entry.content.slice(0, Math.min(entry.content.length, 6_000))}`;
    if (chunk.length > budget && codeSnippets.length > 0) break;
    codeSnippets.push(chunk);
    budget -= chunk.length;
  }

  const userPrompt = [
    `Active methodology profiles: ${profiles.map((p) => `${p.name} (${p.id})`).join(", ")}`,
    `Node.js dependencies hydrated in sandbox: ${hasNodeModules ? "YES (npm/vitest/tsx available)" : "NO (use rg or zero-dep node/mjs checks)"}`,
    "",
    "Repository files in snapshot:",
    fileList,
    "",
    "Baseline sandbox results already executed:",
    baselineSummary,
    "",
    "Rules for `commands` (0 to 3 targeted commands):",
    "- Allowed binaries ONLY: rg, npm, npx, vitest, jest, node, tsx, pytest, go, cargo.",
    "- NO shell chaining or pipes (no ;, &&, ||, |, >, <, $(), backticks). For ripgrep multi-pattern searches use repeated `-e` flags, e.g.: `rg -n -e dangerouslySetInnerHTML -e eval\\( -e rejectUnauthorized src/`.",
    "- Do NOT repeat commands already executed in baseline above. Do NOT use `node -e` (put JS/TS probes in `nodeChecks`).",
    "",
    "Rules for `nodeChecks` (0 to 2 self-contained read-only ESM security probes):",
    "- Must be pure read-only verification scripts (`lang: \"mjs\"` or `\"ts\"`). Print concise PASS/FAIL findings with `console.log` and exit 0 when checks pass (or throw/exit non-zero if a vulnerability/invariant failure is confirmed).",
    "- STRICTLY FORBIDDEN inside `nodeChecks`: child_process, net, http, https, dns, tls, fetch(), WebSocket, process.env, eval(), new Function, or any file write/delete.",
    "- Great uses: reading config/source files via `readFileSync` from `node:fs` to verify security headers/CSP/CORS/cookie flags, or importing a validator/sanitizer from `./src/...` and testing adversarial inputs (XSS, path traversal, forged JWT/signature, SQLi strings).",
    "",
    "Code excerpt:",
    ...codeSnippets,
  ].join("\n");

  return { systemPrompt, userPrompt };
}

function parseJsonLoose(rawText: string): unknown {
  const trimmed = rawText.trim();
  const fenced = trimmed.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  return JSON.parse(fenced ? fenced[1]!.trim() : trimmed);
}

/**
 * Phase 1 LLM Sandbox Planner: asks the pinned official LLM provider (customer BYOK key,
 * zero data sent to 23Security) for targeted read-only verification commands and PoC scripts
 * to run inside the isolated secretless sandbox BEFORE the authoritative Phase 2 zkTLS scoring turn.
 */
export async function proposeLlmSandboxChecks(params: {
  model: ApprovedModelSpec;
  apiKey: string;
  profiles: readonly TestingProfile[];
  snapshot: RepoSnapshot;
  baselineResults: readonly SandboxCommandResult[];
  hasNodeModules: boolean;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<LlmSandboxPlan> {
  const { model, profiles, snapshot, baselineResults, hasNodeModules } = params;
  const trimmedApiKey = params.apiKey.trim();
  if (!trimmedApiKey) {
    throw new Error(`Missing BYOK API key "${model.apiKeyEnvVar}" for Phase 1 sandbox planning.`);
  }

  const endpoint = new URL(model.pinnedApiPath, model.pinnedEndpointOrigin);
  if (endpoint.origin !== model.pinnedEndpointOrigin || endpoint.protocol !== "https:") {
    throw new Error(`Anti-tampering violation: non-pinned planner endpoint "${endpoint.toString()}".`);
  }

  const { systemPrompt, userPrompt } = buildPlannerPrompt({
    profiles,
    snapshot,
    baselineResults,
    hasNodeModules,
  });

  const fetchFn = params.fetchImpl ?? fetch;
  const signal = AbortSignal.timeout(params.timeoutMs ?? 90_000);
  let response: Response;

  if (model.provider === "google") {
    response = await fetchFn(endpoint.toString(), {
      method: "POST",
      signal,
      headers: {
        "Content-Type": "application/json",
        "x-goog-api-key": trimmedApiKey,
      },
      body: JSON.stringify({
        systemInstruction: { parts: [{ text: systemPrompt }] },
        contents: [{ role: "user", parts: [{ text: userPrompt }] }],
        generationConfig: {
          responseMimeType: "application/json",
          responseJsonSchema: GEMINI_SANDBOX_PLAN_JSON_SCHEMA,
          thinkingConfig: { thinkingLevel: "LOW" },
          maxOutputTokens: 4096,
          temperature: 0,
        },
      }),
    });
  } else if (model.provider === "anthropic") {
    const outputConfig: Record<string, unknown> = {
      format: {
        type: "json_schema",
        schema: ANTHROPIC_SANDBOX_PLAN_JSON_SCHEMA,
      },
    };
    if (model.providerEffort) {
      outputConfig.effort = model.providerEffort;
    }
    response = await fetchFn(endpoint.toString(), {
      method: "POST",
      signal,
      headers: {
        "Content-Type": "application/json",
        "x-api-key": trimmedApiKey,
        "anthropic-version": ANTHROPIC_API_VERSION,
      },
      body: JSON.stringify({
        model: model.providerModelId,
        max_tokens: 4096,
        stream: false,
        system: systemPrompt,
        output_config: outputConfig,
        messages: [{ role: "user", content: userPrompt }],
      }),
    });
  } else {
    response = await fetchFn(endpoint.toString(), {
      method: "POST",
      signal,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${trimmedApiKey}`,
      },
      body: JSON.stringify({
        model: model.providerModelId,
        temperature: 0,
        instructions: systemPrompt,
        input: userPrompt,
      }),
    });
  }

  if (!response.ok) {
    throw new Error(`Phase 1 sandbox planner HTTP ${response.status} from ${model.provider}`);
  }

  const body = (await response.json()) as Record<string, unknown>;
  let rawText = "";
  if (model.provider === "google") {
    const candidates = body.candidates as
      | Array<{ content?: { parts?: Array<{ text?: string; thought?: boolean }> } }>
      | undefined;
    const parts = candidates?.[0]?.content?.parts ?? [];
    rawText =
      parts.find((p) => p.thought !== true && typeof p.text === "string" && p.text.trim().length > 0)?.text ??
      parts.find((p) => typeof p.text === "string" && p.text.trim().length > 0)?.text ??
      "";
  } else if (model.provider === "anthropic") {
    const content = body.content as Array<{ type?: string; text?: string }> | undefined;
    rawText =
      content?.find((b) => b.type === "text" && typeof b.text === "string" && b.text.trim().length > 0)?.text ?? "";
  } else if (typeof body.output_text === "string") {
    rawText = body.output_text;
  }

  if (!rawText.trim()) {
    throw new Error(`Empty response from ${model.provider} during Phase 1 sandbox planning`);
  }

  const parsed = LlmSandboxPlanSchema.parse(parseJsonLoose(rawText));
  return {
    commands: parsed.commands,
    nodeChecks: parsed.nodeChecks,
  };
}
