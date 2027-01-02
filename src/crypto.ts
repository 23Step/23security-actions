import { webcrypto } from "node:crypto";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

const subtle = globalThis.crypto?.subtle ?? webcrypto.subtle;
const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;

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

/**
 * NIST FIPS 204 ML-DSA-87 Public JWK encoded per RFC 9964 (`kty: "AKP"`).
 */
export interface MlDsa87PublicJwk {
  kty: "AKP";
  alg: "ML-DSA-87";
  pub: string;
  kid: string;
  use?: "sig";
}

/**
 * Legacy Ed25519 Public JWK — retained solely for offline verification of historical bundles.
 */
export interface Ed25519PublicJwk {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  kid: string;
  use?: "sig";
  alg?: "EdDSA";
}

export type SigningPublicJwk = MlDsa87PublicJwk | Ed25519PublicJwk;
export type BundleSigningAlg = "ML-DSA-87" | "EdDSA";

export interface JwksDocument {
  keys: SigningPublicJwk[];
}

export interface ZkTlsProvenanceBlock {
  protocol: "tlsn-proxy-tls13";
  tlsVersion: "TLSv1.3" | "TLSv1.2";
  providerHost: string;
  providerPath: string;
  sessionId: string;
  verifierKeyId: string;
  systemPromptSha256: string;
  verifiedAt: string;
}

export interface GitLockProvenanceBlock {
  scmProvider: "github" | "gitlab" | "bitbucket" | "azure_devops" | "git";
  repository: string;
  commitSha: string;
  treeSha: string;
  snapshotCommitment: string;
  snapshotByteLength: number;
  fileManifestSha256?: string;
}

export interface SignedAttestationBundle {
  bundleVersion: "23sec.signed-bundle.v1" | "23sec.signed-bundle.v2";
  kid: string;
  alg: BundleSigningAlg;
  payload: {
    runId: string;
    companySlug: string;
    repositoryId: string;
    repository?: string;
    commitSha: string;
    actionVersion: string;
    attestationMode?: "zktls_git_lock" | "github_oidc_v1";
    scoreIdentifier: "23Sec-V1.0-Gemini" | "23Sec-V1.0-Opus" | "23Sec-V1.0-Astra";
    modelId:
      | "gemini-neon-1-xhard"
      | "opus-5.6-max"
      | "astra-6.3-max"
      | "gemini-neon xhard"
      | "opus 5.6 max"
      | "Astra 6.3 max";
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
    git?: GitLockProvenanceBlock;
    zktls?: ZkTlsProvenanceBlock;
    sandbox?: {
      capabilitiesExecuted: Array<"scan" | "poc" | "repo-tests">;
      toolsExecuted: string[];
      vulnDbDigest?: string;
      toolTranscriptCommitment?: string;
      testsPassed: number;
      testsFailed: number;
    };
    evidenceVault?: {
      bundleSha256: string;
      encryptionAlg: "ML-KEM-768-AES-256-GCM" | "AES-256-GCM-SCRYPT" | "AES-256-GCM-PBKDF2" | "NONE";
      controlsEvaluated: number;
      controlsPassed: number;
      controlsFailed: number;
      frameworks: string[];
      sinks: Array<"artifact" | "git" | "s3" | "r2" | "gcs">;
      capturedAt: string;
    };
    oidc?: {
      issuer: string;
      repositoryId: string;
      sha: string;
      jobWorkflowRef: string;
      jobWorkflowSha: string;
      runnerEnvironment: string;
      jti: string;
    };
    attestedAt: string;
  };
  payloadSha256: string;
  signature: string; // base64url ML-DSA-87 (or legacy Ed25519) signature over UTF-8 canonicalJson(payload)
}

export interface VerifyOptions {
  allowedWorkflowPrefix?: string;
  /** When true, rejects legacy Ed25519 (EdDSA) bundles and enforces NIST FIPS 204 ML-DSA-87. */
  requirePqc?: boolean;
}

export interface VerificationResult {
  valid: boolean;
  algorithm: BundleSigningAlg | string;
  attestationMode: "zktls_git_lock" | "github_oidc_v1";
  isPostQuantum: boolean;
  legacyWarning?: string;
  checks: {
    keyFound: boolean;
    payloadDigestMatches: boolean;
    signatureValid: boolean;
    provenanceValid: boolean;
    githubHostedRunner: boolean;
    pinnedOfficialWorkflow: boolean;
    zktlsVerified: boolean;
    gitHashLocked: boolean;
    approvedModelBinding: boolean;
  };
  errors: string[];
}

function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
  if (typeof input !== "string" || input.length === 0 || input.length % 4 === 1 || !BASE64URL_RE.test(input)) {
    throw new Error("Invalid base64url encoding");
  }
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
  "gemini-neon-1-xhard": "23Sec-V1.0-Gemini",
  "opus-5.6-max": "23Sec-V1.0-Opus",
  "astra-6.3-max": "23Sec-V1.0-Astra",
  // Legacy V1.0 spaced IDs retained for offline verification of historical bundles
  "gemini-neon xhard": "23Sec-V1.0-Gemini",
  "opus 5.6 max": "23Sec-V1.0-Opus",
  "Astra 6.3 max": "23Sec-V1.0-Astra",
};

const DEFAULT_ALLOWED_WORKFLOW_PREFIX =
  "23Step/23security-actions/.github/workflows/23sec-attest.yml@";

export async function verifySignedAttestationBundle(
  bundle: SignedAttestationBundle,
  jwks: JwksDocument,
  optionsOrPrefix: string | VerifyOptions = DEFAULT_ALLOWED_WORKFLOW_PREFIX,
): Promise<VerificationResult> {
  const allowedWorkflowPrefix =
    typeof optionsOrPrefix === "string"
      ? optionsOrPrefix
      : (optionsOrPrefix.allowedWorkflowPrefix ?? DEFAULT_ALLOWED_WORKFLOW_PREFIX);
  const requirePqc = typeof optionsOrPrefix === "object" ? Boolean(optionsOrPrefix.requirePqc) : false;

  const errors: string[] = [];
  const alg = bundle.alg;
  const isPostQuantum = alg === "ML-DSA-87";
  let legacyWarning: string | undefined;

  let key: SigningPublicJwk | undefined;
  if (alg === "ML-DSA-87") {
    key = jwks.keys.find(
      (k): k is MlDsa87PublicJwk => k.kid === bundle.kid && k.kty === "AKP" && k.alg === "ML-DSA-87",
    );
  } else if (alg === "EdDSA") {
    key = jwks.keys.find(
      (k): k is Ed25519PublicJwk => k.kid === bundle.kid && k.kty === "OKP" && k.crv === "Ed25519",
    );
    legacyWarning =
      "Legacy Ed25519 (EdDSA) attestation — NIST/NSA deprecated Ed25519 on Dec 30, 2026 (disallowed for new signatures after Dec 31, 2027).";
  } else {
    errors.push(`Unsupported signature algorithm "${String(alg)}". Expected ML-DSA-87 (NIST FIPS 204).`);
  }

  const keyFound = Boolean(key);
  if (!keyFound && (alg === "ML-DSA-87" || alg === "EdDSA")) {
    errors.push(`Signing key "${bundle.kid}" (${alg}) not found in JWKS.`);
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
  if (alg === "EdDSA" && requirePqc) {
    errors.push("Legacy Ed25519 signature rejected because strict post-quantum mode (--require-pqc) is enabled.");
  } else if (key) {
    try {
      const sigBytes = base64UrlToBytes(bundle.signature);
      if (key.kty === "AKP" && alg === "ML-DSA-87") {
        const pubBytes = base64UrlToBytes(key.pub);
        if (pubBytes.length !== ml_dsa87.lengths.publicKey) {
          errors.push(`Invalid ML-DSA-87 public key length (${pubBytes.length} bytes).`);
        } else if (sigBytes.length !== ml_dsa87.lengths.signature) {
          errors.push(`Invalid ML-DSA-87 signature length (${sigBytes.length} bytes).`);
        } else {
          signatureValid = ml_dsa87.verify(sigBytes, payloadBytes, pubBytes);
          if (!signatureValid) {
            errors.push("Post-quantum ML-DSA-87 cryptographic signature verification failed.");
          }
        }
      } else if (key.kty === "OKP" && alg === "EdDSA") {
        const cryptoKey = await subtle.importKey(
          "jwk",
          { kty: "OKP", crv: "Ed25519", x: key.x, ext: true },
          { name: "Ed25519" },
          false,
          ["verify"],
        );
        signatureValid = await subtle.verify("Ed25519", cryptoKey, sigBytes, payloadBytes);
        if (!signatureValid) {
          errors.push("Legacy Ed25519 cryptographic signature verification failed.");
        }
      }
    } catch (err) {
      errors.push(`Signature verification error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

const APPROVED_PROVIDER_HOSTS: Readonly<Record<string, string>> = {
  "gemini-neon-1-xhard": "generativelanguage.googleapis.com",
  "opus-5.6-max": "api.anthropic.com",
  "astra-6.3-max": "api.astra.ai",
  // Legacy V1.0 spaced IDs retained for offline verification of historical bundles
  "gemini-neon xhard": "generativelanguage.googleapis.com",
  "opus 5.6 max": "api.anthropic.com",
  "Astra 6.3 max": "api.astra.ai",
};

  const isZkTlsMode =
    bundle.payload.attestationMode === "zktls_git_lock" || Boolean(bundle.payload.zktls);
  const attestationMode: "zktls_git_lock" | "github_oidc_v1" = isZkTlsMode
    ? "zktls_git_lock"
    : "github_oidc_v1";

  let githubHostedRunner = false;
  let pinnedOfficialWorkflow = false;
  let zktlsVerified = false;
  let gitHashLocked = false;
  let provenanceValid = false;

  if (isZkTlsMode) {
    const z = bundle.payload.zktls;
    const g = bundle.payload.git;
    const expectedHost = APPROVED_PROVIDER_HOSTS[bundle.payload.modelId];

    zktlsVerified = Boolean(
      z &&
        z.protocol === "tlsn-proxy-tls13" &&
        (z.tlsVersion === "TLSv1.3" || z.tlsVersion === "TLSv1.2") &&
        expectedHost &&
        z.providerHost.toLowerCase() === expectedHost &&
        /^sha256:[a-f0-9]{64}$/.test(z.systemPromptSha256) &&
        z.sessionId.length >= 4,
    );
    if (!zktlsVerified) {
      errors.push(
        `Invalid zkTLS provenance block (host="${z?.providerHost ?? "missing"}", expected="${expectedHost ?? "unknown"}").`,
      );
    }

    gitHashLocked = Boolean(
      g &&
        /^[a-f0-9]{40}$/.test(g.commitSha) &&
        g.commitSha === bundle.payload.commitSha &&
        /^[a-f0-9]{40}$/.test(g.treeSha) &&
        /^(?:blake3|sha256):[a-f0-9]{64}$/.test(g.snapshotCommitment) &&
        g.snapshotByteLength > 0,
    );
    if (!gitHashLocked) {
      errors.push("Invalid or incomplete Git hash lock (commitSha, treeSha, or snapshotCommitment missing/mismatched).");
    }

    // Optional OIDC enrichment check when present alongside zkTLS
    if (bundle.payload.oidc) {
      githubHostedRunner = bundle.payload.oidc.runnerEnvironment === "github-hosted";
      pinnedOfficialWorkflow =
        bundle.payload.oidc.jobWorkflowRef.startsWith(allowedWorkflowPrefix) &&
        /^[a-f0-9]{40}$/.test(bundle.payload.oidc.jobWorkflowSha);
    }

    provenanceValid = zktlsVerified && gitHashLocked;
  } else {
    githubHostedRunner = bundle.payload.oidc?.runnerEnvironment === "github-hosted";
    if (!githubHostedRunner) {
      errors.push(`Invalid runner_environment: ${bundle.payload.oidc?.runnerEnvironment ?? "missing"}`);
    }

    pinnedOfficialWorkflow =
      Boolean(bundle.payload.oidc?.jobWorkflowRef?.startsWith(allowedWorkflowPrefix)) &&
      /^[a-f0-9]{40}$/.test(bundle.payload.oidc?.jobWorkflowSha ?? "");
    if (!pinnedOfficialWorkflow) {
      errors.push(
        `Workflow ref "${bundle.payload.oidc?.jobWorkflowRef ?? "missing"}" is not a pinned official 23Security workflow.`,
      );
    }

    provenanceValid = githubHostedRunner && pinnedOfficialWorkflow;
  }

  const approvedModelBinding = MODEL_SCORE_MAP[bundle.payload.modelId] === bundle.payload.scoreIdentifier;
  if (!approvedModelBinding) {
    errors.push(`Model "${bundle.payload.modelId}" does not match score identifier "${bundle.payload.scoreIdentifier}".`);
  }

  const valid =
    keyFound &&
    payloadDigestMatches &&
    signatureValid &&
    provenanceValid &&
    approvedModelBinding &&
    !(alg === "EdDSA" && requirePqc);

  return {
    valid,
    algorithm: alg,
    attestationMode,
    isPostQuantum,
    ...(legacyWarning ? { legacyWarning } : {}),
    checks: {
      keyFound,
      payloadDigestMatches,
      signatureValid,
      provenanceValid,
      githubHostedRunner,
      pinnedOfficialWorkflow,
      zktlsVerified,
      gitHashLocked,
      approvedModelBinding,
    },
    errors,
  };
}
