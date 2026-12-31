import { webcrypto } from "node:crypto";

const subtle = globalThis.crypto?.subtle ?? webcrypto.subtle;

/**
 * Deterministic canonical JSON serialization (recursively sorted object keys).
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

export interface Ed25519PublicJwk {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  kid: string;
  use?: "sig";
  alg?: "EdDSA";
}

export interface JwksDocument {
  keys: Ed25519PublicJwk[];
}

export interface SignedAttestationBundle {
  bundleVersion: "23sec.signed-bundle.v1";
  kid: string;
  alg: "EdDSA";
  payload: {
    runId: string;
    companySlug: string;
    repositoryId: string;
    commitSha: string;
    actionVersion: string;
    scoreIdentifier: "23Sec-V1.0-Gemini" | "23Sec-V1.0-Opus" | "23Sec-V1.0-Astra";
    modelId: "gemini-neon xhard" | "opus 5.6 max" | "Astra 6.3 max";
    score: number;
    maxScore: 950;
    grade: "A+" | "A" | "B" | "C" | "D" | "F";
    severityCounts: {
      critical: number;
      high: number;
      medium: number;
      low: number;
      info: number;
    };
    domainCoverageScore: number;
    tokenUsage: {
      inputTokens: number;
      outputTokens: number;
      totalTokens: number;
    };
    profiles: Array<{
      profileId: string;
      version: string;
      promptDigest: string;
    }>;
    oidc: {
      issuer: string;
      repositoryId: string;
      sha: string;
      jobWorkflowRef: string;
      jobWorkflowSha: string;
      runnerEnvironment: "github-hosted";
      jti: string;
    };
    attestedAt: string;
  };
  payloadSha256: string;
  signature: string; // base64url Ed25519 signature over UTF-8 canonicalJson(payload)
}

export interface VerificationResult {
  valid: boolean;
  checks: {
    keyFound: boolean;
    payloadDigestMatches: boolean;
    signatureValid: boolean;
    githubHostedRunner: boolean;
    pinnedOfficialWorkflow: boolean;
    approvedModelBinding: boolean;
  };
  errors: string[];
}

function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function bytesToHex(bytes: ArrayBuffer): string {
  return Array.from(new Uint8Array(bytes))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

const MODEL_SCORE_MAP: Record<string, string> = {
  "gemini-neon xhard": "23Sec-V1.0-Gemini",
  "opus 5.6 max": "23Sec-V1.0-Opus",
  "Astra 6.3 max": "23Sec-V1.0-Astra",
};

export async function verifySignedAttestationBundle(
  bundle: SignedAttestationBundle,
  jwks: JwksDocument,
  allowedWorkflowPrefix = "23Step/23security-actions/.github/workflows/23sec-attest.yml@",
): Promise<VerificationResult> {
  const errors: string[] = [];
  const key = jwks.keys.find((k) => k.kid === bundle.kid && k.kty === "OKP" && k.crv === "Ed25519");
  const keyFound = Boolean(key);
  if (!keyFound) {
    errors.push(`Signing key "${bundle.kid}" not found in JWKS.`);
  }

  const canonical = canonicalJson(bundle.payload);
  const payloadBytes = new TextEncoder().encode(canonical);
  const digestBuf = await subtle.digest("SHA-256", payloadBytes);
  const computedDigest = `sha256:${bytesToHex(digestBuf)}`;
  const payloadDigestMatches = computedDigest === bundle.payloadSha256;
  if (!payloadDigestMatches) {
    errors.push(`Payload digest mismatch (expected ${bundle.payloadSha256}, computed ${computedDigest}).`);
  }

  let signatureValid = false;
  if (key) {
    try {
      const cryptoKey = await subtle.importKey(
        "jwk",
        { kty: "OKP", crv: "Ed25519", x: key.x, ext: true },
        { name: "Ed25519" },
        false,
        ["verify"],
      );
      const sigBytes = base64UrlToBytes(bundle.signature);
      signatureValid = await subtle.verify("Ed25519", cryptoKey, sigBytes, payloadBytes);
      if (!signatureValid) {
        errors.push("Ed25519 cryptographic signature verification failed.");
      }
    } catch (err) {
      errors.push(`Signature verification error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const githubHostedRunner = bundle.payload.oidc.runnerEnvironment === "github-hosted";
  if (!githubHostedRunner) {
    errors.push(`Invalid runner_environment: ${bundle.payload.oidc.runnerEnvironment}`);
  }

  const pinnedOfficialWorkflow =
    bundle.payload.oidc.jobWorkflowRef.startsWith(allowedWorkflowPrefix) &&
    /^[a-f0-9]{40}$/.test(bundle.payload.oidc.jobWorkflowSha);
  if (!pinnedOfficialWorkflow) {
    errors.push(`Workflow ref "${bundle.payload.oidc.jobWorkflowRef}" is not a pinned official 23Security workflow.`);
  }

  const approvedModelBinding = MODEL_SCORE_MAP[bundle.payload.modelId] === bundle.payload.scoreIdentifier;
  if (!approvedModelBinding) {
    errors.push(`Model "${bundle.payload.modelId}" does not match score identifier "${bundle.payload.scoreIdentifier}".`);
  }

  const valid =
    keyFound &&
    payloadDigestMatches &&
    signatureValid &&
    githubHostedRunner &&
    pinnedOfficialWorkflow &&
    approvedModelBinding;

  return {
    valid,
    checks: {
      keyFound,
      payloadDigestMatches,
      signatureValid,
      githubHostedRunner,
      pinnedOfficialWorkflow,
      approvedModelBinding,
    },
    errors,
  };
}
