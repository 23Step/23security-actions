export type ApprovedModelId =
  | "gemini-neon-1-xhard"
  | "opus-5.6-max"
  | "astra-6.3-max";

export type LegacyApprovedModelId =
  | "gemini-neon xhard"
  | "opus 5.6 max"
  | "Astra 6.3 max";

export type LatestModelAlias =
  | "gemini-neon-latest"
  | "opus-latest"
  | "astra-latest";

export type ScoreIdentifier =
  | "23Sec-V1.0-Gemini"
  | "23Sec-V1.0-Opus"
  | "23Sec-V1.0-Astra";

export type ModelProvider = "google" | "anthropic" | "astra";

export type ReasoningEffort = "low" | "medium" | "high" | "xhigh" | "max";

export interface ApprovedModelSpec {
  readonly modelId: ApprovedModelId;
  readonly latestAlias: LatestModelAlias;
  readonly legacyModelId: LegacyApprovedModelId;
  readonly providerModelId: string;
  readonly providerEffort?: ReasoningEffort;
  readonly scoreIdentifier: ScoreIdentifier;
  readonly provider: ModelProvider;
  readonly displayName: string;
  readonly pinnedEndpointOrigin: string;
  readonly pinnedApiPath: string;
  readonly apiKeyEnvVar: string;
  readonly accentColor: string;
}

export const APPROVED_MODELS: Readonly<Record<ApprovedModelId, ApprovedModelSpec>> = Object.freeze({
  "gemini-neon-1-xhard": {
    modelId: "gemini-neon-1-xhard",
    latestAlias: "gemini-neon-latest",
    legacyModelId: "gemini-neon xhard",
    providerModelId: "gemini-neon-xhard",
    scoreIdentifier: "23Sec-V1.0-Gemini",
    provider: "google",
    displayName: "Gemini Neon 1 XHard",
    pinnedEndpointOrigin: "https://generativelanguage.googleapis.com",
    pinnedApiPath: "/v1beta/models/gemini-neon-xhard:generateContent",
    apiKeyEnvVar: "GEMINI_API_KEY",
    accentColor: "#38bdf8",
  },
  "opus-5.6-max": {
    modelId: "opus-5.6-max",
    latestAlias: "opus-latest",
    legacyModelId: "opus 5.6 max",
    // Temporary testing override: cheapest Anthropic model (revert to claude-opus-5-6 / max after E2E testing)
    providerModelId: "claude-haiku-5-5",
    providerEffort: "low",
    scoreIdentifier: "23Sec-V1.0-Opus",
    provider: "anthropic",
    displayName: "Opus 5.6 Max",
    pinnedEndpointOrigin: "https://api.anthropic.com",
    pinnedApiPath: "/v1/messages",
    apiKeyEnvVar: "OPUS_API_KEY",
    accentColor: "#f59e0b",
  },
  "astra-6.3-max": {
    modelId: "astra-6.3-max",
    latestAlias: "astra-latest",
    legacyModelId: "Astra 6.3 max",
    providerModelId: "Astra 6.3 max",
    scoreIdentifier: "23Sec-V1.0-Astra",
    provider: "astra",
    displayName: "Astra 6.3 Max",
    pinnedEndpointOrigin: "https://api.astra.ai",
    pinnedApiPath: "/v1/responses",
    apiKeyEnvVar: "ASTRA_API_KEY",
    accentColor: "#a78bfa",
  },
});

export const APPROVED_MODEL_IDS: readonly ApprovedModelId[] = Object.freeze([
  "gemini-neon-1-xhard",
  "opus-5.6-max",
  "astra-6.3-max",
]);

export const DEFAULT_LATEST_MODEL_ALIASES: readonly LatestModelAlias[] = Object.freeze([
  "gemini-neon-latest",
  "opus-latest",
  "astra-latest",
]);

export const DEFAULT_MODELS_INPUT = DEFAULT_LATEST_MODEL_ALIASES.join(",");

export const LATEST_MODEL_ALIAS_MAP: Readonly<Record<LatestModelAlias, ApprovedModelId>> = Object.freeze({
  "gemini-neon-latest": "gemini-neon-1-xhard",
  "opus-latest": "opus-5.6-max",
  "astra-latest": "astra-6.3-max",
});

export const LEGACY_MODEL_ID_MAP: Readonly<Record<LegacyApprovedModelId, ApprovedModelId>> = Object.freeze({
  "gemini-neon xhard": "gemini-neon-1-xhard",
  "opus 5.6 max": "opus-5.6-max",
  "Astra 6.3 max": "astra-6.3-max",
});

const MODEL_ALIAS_LOOKUP: Readonly<Record<string, ApprovedModelId>> = Object.freeze({
  // Canonical versioned IDs
  "gemini-neon-1-xhard": "gemini-neon-1-xhard",
  "opus-5.6-max": "opus-5.6-max",
  "astra-6.3-max": "astra-6.3-max",
  // Latest aliases
  "gemini-neon-latest": "gemini-neon-1-xhard",
  "gemini-latest": "gemini-neon-1-xhard",
  "opus-latest": "opus-5.6-max",
  "astra-latest": "astra-6.3-max",
  // Family shorthand aliases
  gemini: "gemini-neon-1-xhard",
  opus: "opus-5.6-max",
  astra: "astra-6.3-max",
  // Legacy V1.0 spaced IDs (backward compatibility)
  "gemini-neon xhard": "gemini-neon-1-xhard",
  "opus 5.6 max": "opus-5.6-max",
  "astra 6.3 max": "astra-6.3-max",
});

export const SCORE_IDENTIFIER_TO_MODEL: Readonly<Record<ScoreIdentifier, ApprovedModelId>> = Object.freeze({
  "23Sec-V1.0-Gemini": "gemini-neon-1-xhard",
  "23Sec-V1.0-Opus": "opus-5.6-max",
  "23Sec-V1.0-Astra": "astra-6.3-max",
});

export function isApprovedModelId(value: string): value is ApprovedModelId {
  return Object.prototype.hasOwnProperty.call(APPROVED_MODELS, value);
}

/**
 * Resolves a single canonical model ID, `-latest` alias, family shorthand, or legacy V1.0
 * spaced ID into its canonical versioned `ApprovedModelId`. Returns `null` for `"*"` or unknown values.
 */
export function normalizeModelId(value: string): ApprovedModelId | null {
  const key = value.trim().toLowerCase();
  return MODEL_ALIAS_LOOKUP[key] ?? null;
}

/**
 * Resolves a CSV string or array of model selectors — supporting canonical versioned IDs
 * (`gemini-neon-1-xhard`, `opus-5.6-max`, `astra-6.3-max`), `-latest` aliases
 * (`gemini-neon-latest`, `opus-latest`, `astra-latest`), wildcard (`*`), and legacy spaced IDs —
 * into a deduplicated list of canonical `ApprovedModelId`s.
 */
export function resolveModelInputs(input: string | readonly string[]): ApprovedModelId[] {
  const rawTokens = (typeof input === "string" ? input.split(",") : input)
    .map((s) => s.trim())
    .filter(Boolean);

  if (rawTokens.length === 0) {
    throw new Error(
      `At least one approved model must be selected. Allowed: ${APPROVED_MODEL_IDS.join(", ")}, ${DEFAULT_LATEST_MODEL_ALIASES.join(", ")}, or "*".`,
    );
  }

  const resolved: ApprovedModelId[] = [];
  const seen = new Set<ApprovedModelId>();
  const add = (id: ApprovedModelId) => {
    if (!seen.has(id)) {
      seen.add(id);
      resolved.push(id);
    }
  };

  for (const token of rawTokens) {
    if (token === "*") {
      for (const id of APPROVED_MODEL_IDS) {
        add(id);
      }
      continue;
    }
    const normalized = normalizeModelId(token);
    if (!normalized) {
      throw new Error(
        `Model "${token}" is not approved for 23Sec V1.0 attestation. Allowed models: ${APPROVED_MODEL_IDS.join(", ")}, ${DEFAULT_LATEST_MODEL_ALIASES.join(", ")}, or "*".`,
      );
    }
    add(normalized);
  }

  return resolved;
}

export function getApprovedModelSpec(modelId: string): ApprovedModelSpec {
  const canonical = isApprovedModelId(modelId) ? modelId : normalizeModelId(modelId);
  if (!canonical) {
    throw new Error(
      `Model "${modelId}" is not approved for 23Sec V1.0 attestation. Allowed models: ${APPROVED_MODEL_IDS.join(", ")}, ${DEFAULT_LATEST_MODEL_ALIASES.join(", ")}, or "*".`,
    );
  }
  return APPROVED_MODELS[canonical];
}

/**
 * Environment variables that could redirect model traffic or weaken TLS verification.
 * Any presence in an attested GitHub-hosted run immediately aborts execution.
 */
export const FORBIDDEN_OVERRIDE_ENV_VARS: readonly string[] = Object.freeze([
  "GEMINI_API_BASE",
  "GOOGLE_GEMINI_BASE_URL",
  "GOOGLE_API_BASE_URL",
  "ANTHROPIC_BASE_URL",
  "OPUS_API_BASE",
  "ASTRA_BASE_URL",
  "OPENAI_BASE_URL",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "ALL_PROXY",
  "http_proxy",
  "https_proxy",
  "all_proxy",
  "NODE_EXTRA_CA_CERTS",
]);

export type RunnerTrustMode = "zktls" | "github_oidc";

export interface AntiTamperCheckOptions {
  env: Record<string, string | undefined>;
  allowLocalDryRun?: boolean;
  /**
   * - `"zktls"`: Universal OSS runner mode (works across GitHub, GitLab, Bitbucket,
   *   Azure DevOps, self-hosted Git, and local runners — TLS authenticity is proven
   *   cryptographically via Proxy-Mode TLS 1.3 zkTLS + Git-tree hash lock).
   * - `"github_oidc"`: Legacy v1.0 mode requiring official `github-hosted` runner env vars.
   */
  mode?: RunnerTrustMode;
}

export function assertUntamperedRunnerEnvironment(options: AntiTamperCheckOptions): void {
  const { env, allowLocalDryRun = false, mode = "github_oidc" } = options;

  if (env.NODE_TLS_REJECT_UNAUTHORIZED === "0") {
    throw new Error("Anti-tampering violation: NODE_TLS_REJECT_UNAUTHORIZED=0 is strictly prohibited.");
  }

  for (const forbiddenVar of FORBIDDEN_OVERRIDE_ENV_VARS) {
    const val = env[forbiddenVar];
    if (val && val.trim().length > 0) {
      throw new Error(
        `Anti-tampering violation: custom endpoint or proxy override "${forbiddenVar}" is strictly prohibited.`,
      );
    }
  }

  if (!allowLocalDryRun && mode === "github_oidc") {
    if (env.GITHUB_ACTIONS !== "true") {
      throw new Error("Anti-tampering violation: attested runs must execute inside GitHub Actions.");
    }
    if (env.RUNNER_ENVIRONMENT !== "github-hosted") {
      throw new Error(
        `Anti-tampering violation: self-hosted or non-standard runner "${env.RUNNER_ENVIRONMENT ?? "unknown"}" is rejected. Only official "github-hosted" runners are accepted.`,
      );
    }
  }
}
