export type ApprovedModelId =
  | "gemini-neon-1-xhard"
  | "opus-5.6-max"
  | "astra-6.3-max";

export type LegacyApprovedModelId =
  | "gemini-neon xhard"
  | "opus 5.6 max"
  | "Astra 6.3 max";

export type ModelBrandSelector = "gemini" | "opus" | "astra";

export type ScoreIdentifier =
  | "23Sec-V1.0-Gemini"
  | "23Sec-V1.0-Opus"
  | "23Sec-V1.0-Astra";

export type ModelProvider = "google" | "anthropic" | "astra";

export type ReasoningEffort = "low" | "medium" | "high" | "xhigh" | "max";

export interface ApprovedModelSpec {
  readonly modelId: ApprovedModelId;
  readonly brandSelector: ModelBrandSelector;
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
    brandSelector: "gemini",
    legacyModelId: "gemini-neon xhard",
    providerModelId: "gemini-4-neon",
    scoreIdentifier: "23Sec-V1.0-Gemini",
    provider: "google",
    displayName: "Gemini Neon 1 XHard",
    pinnedEndpointOrigin: "https://generativelanguage.googleapis.com",
    pinnedApiPath: "/v1beta/models/gemini-4-neon:generateContent",
    apiKeyEnvVar: "GEMINI_API_KEY",
    accentColor: "#38bdf8",
  },
  "opus-5.6-max": {
    modelId: "opus-5.6-max",
    brandSelector: "opus",
    legacyModelId: "opus 5.6 max",
    providerModelId: "claude-opus-5-6",
    providerEffort: "max",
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
    brandSelector: "astra",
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

export const APPROVED_MODEL_BRANDS: readonly ModelBrandSelector[] = Object.freeze([
  "gemini",
  "opus",
  "astra",
]);

export const DEFAULT_MODELS_INPUT = APPROVED_MODEL_BRANDS.join(",");

export const MODEL_BRAND_MAP: Readonly<Record<ModelBrandSelector, ApprovedModelId>> = Object.freeze({
  gemini: "gemini-neon-1-xhard",
  opus: "opus-5.6-max",
  astra: "astra-6.3-max",
});

export const LEGACY_MODEL_ID_MAP: Readonly<Record<LegacyApprovedModelId, ApprovedModelId>> = Object.freeze({
  "gemini-neon xhard": "gemini-neon-1-xhard",
  "opus 5.6 max": "opus-5.6-max",
  "Astra 6.3 max": "astra-6.3-max",
});

const MODEL_ID_LOOKUP: Readonly<Record<string, ApprovedModelId>> = Object.freeze({
  // Canonical versioned IDs
  "gemini-neon-1-xhard": "gemini-neon-1-xhard",
  "opus-5.6-max": "opus-5.6-max",
  "astra-6.3-max": "astra-6.3-max",
  // Brand selectors
  gemini: "gemini-neon-1-xhard",
  opus: "opus-5.6-max",
  astra: "astra-6.3-max",
  // Legacy V1.0 spaced IDs (backward compatibility for historical bundle verification)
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
 * Resolves a single canonical model ID, brand selector, or legacy V1.0 spaced ID into its
 * canonical versioned `ApprovedModelId` (for bundle verification & spec lookup).
 */
export function normalizeModelId(value: string): ApprovedModelId | null {
  const key = value.trim().toLowerCase();
  return MODEL_ID_LOOKUP[key] ?? null;
}

/**
 * Strictly resolves runner config `models` inputs.
 * Because Runner v1 locks exact models per brand (`23Sec-V1.0`), only brand selectors
 * (`gemini`, `opus`, `astra`) and wildcard (`*`) are accepted in CI configs.
 */
export function resolveModelInputs(input: string | readonly string[]): ApprovedModelId[] {
  const rawTokens = (typeof input === "string" ? input.split(",") : input)
    .map((s) => s.trim())
    .filter(Boolean);

  if (rawTokens.length === 0) {
    throw new Error(
      `At least one approved model brand must be selected. Allowed: ${APPROVED_MODEL_BRANDS.join(", ")}, or "*".`,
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
    const key = token.toLowerCase();
    if (!Object.prototype.hasOwnProperty.call(MODEL_BRAND_MAP, key)) {
      throw new Error(
        `Invalid model selector "${token}". Runner v1 locks exact models per brand — use brand selectors: ${APPROVED_MODEL_BRANDS.join(", ")}, or "*".`,
      );
    }
    add(MODEL_BRAND_MAP[key as ModelBrandSelector]);
  }

  return resolved;
}

export function getApprovedModelSpec(modelId: string): ApprovedModelSpec {
  const canonical = isApprovedModelId(modelId) ? modelId : normalizeModelId(modelId);
  if (!canonical) {
    throw new Error(
      `Model "${modelId}" is not approved for 23Sec V1.0 attestation. Allowed brands: ${APPROVED_MODEL_BRANDS.join(", ")}, or "*".`,
    );
  }
  return APPROVED_MODELS[canonical];
}

function isLoopbackDevApi(rawUrl: string | undefined): boolean {
  if (!rawUrl?.trim()) return false;
  try {
    const parsed = new URL(rawUrl.trim());
    return (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost")
    );
  } catch {
    return false;
  }
}

/**
 * Resolves the runtime model specification for a runner execution.
 * Production runs ALWAYS return the immutable `23Sec-V1.0` frontier models (`gemini-4-neon`,
 * `claude-opus-5-6`, `Astra 6.3 max`).
 *
 * Strictly for local dev/staging E2E CI suites (`SEC23_E2E_DEV_MODEL=true` COMBINED WITH a
 * loopback `SEC23_LOCAL_DEV_API=http://127.0.0.1:...`), maps Gemini to the Free-Tier-capable
 * `gemini-3.5-flash-lite` endpoint while keeping `generativelanguage.googleapis.com` TLS 1.3 pinned.
 * Never activates against production `https://api.23security.io`.
 */
export function resolveRuntimeModelSpec(
  modelId: string,
  env?: Record<string, string | undefined>,
): ApprovedModelSpec {
  const base = getApprovedModelSpec(modelId);
  if (
    env?.SEC23_E2E_DEV_MODEL === "true" &&
    isLoopbackDevApi(env.SEC23_LOCAL_DEV_API) &&
    base.modelId === "gemini-neon-1-xhard"
  ) {
    return Object.freeze({
      ...base,
      providerModelId: "gemini-3.5-flash-lite",
      pinnedApiPath: "/v1beta/models/gemini-3.5-flash-lite:generateContent",
    });
  }
  return base;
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
