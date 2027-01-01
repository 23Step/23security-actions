export type ApprovedModelId =
  | "gemini-neon xhard"
  | "opus 5.6 max"
  | "Astra 6.3 max";

export type ScoreIdentifier =
  | "23Sec-V1.0-Gemini"
  | "23Sec-V1.0-Opus"
  | "23Sec-V1.0-Astra";

export type ModelProvider = "google" | "anthropic" | "astra";

export type ReasoningEffort = "low" | "medium" | "high" | "xhigh" | "max";

export interface ApprovedModelSpec {
  readonly modelId: ApprovedModelId;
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
  "gemini-neon xhard": {
    modelId: "gemini-neon xhard",
    providerModelId: "gemini-neon-xhard",
    scoreIdentifier: "23Sec-V1.0-Gemini",
    provider: "google",
    displayName: "Gemini Neon XHard",
    pinnedEndpointOrigin: "https://generativelanguage.googleapis.com",
    pinnedApiPath: "/v1beta/models/gemini-neon-xhard:generateContent",
    apiKeyEnvVar: "GEMINI_API_KEY",
    accentColor: "#38bdf8",
  },
  "opus 5.6 max": {
    modelId: "opus 5.6 max",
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
  "Astra 6.3 max": {
    modelId: "Astra 6.3 max",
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
  "gemini-neon xhard",
  "opus 5.6 max",
  "Astra 6.3 max",
]);

export const SCORE_IDENTIFIER_TO_MODEL: Readonly<Record<ScoreIdentifier, ApprovedModelId>> = Object.freeze({
  "23Sec-V1.0-Gemini": "gemini-neon xhard",
  "23Sec-V1.0-Opus": "opus 5.6 max",
  "23Sec-V1.0-Astra": "Astra 6.3 max",
});

export function isApprovedModelId(value: string): value is ApprovedModelId {
  return Object.prototype.hasOwnProperty.call(APPROVED_MODELS, value);
}

export function getApprovedModelSpec(modelId: string): ApprovedModelSpec {
  if (!isApprovedModelId(modelId)) {
    throw new Error(
      `Model "${modelId}" is not approved for 23Sec V1.0 attestation. Allowed models: ${APPROVED_MODEL_IDS.join(", ")}`,
    );
  }
  return APPROVED_MODELS[modelId];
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
