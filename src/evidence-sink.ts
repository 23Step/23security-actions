import { createHash, createHmac } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { EvidenceSinkKind, MlKem768EvidenceKeyPair, SealedEvidenceVaultEnvelope } from "./evidence.js";

export interface ParsedBucketTarget {
  kind: "s3" | "r2" | "gcs";
  bucket: string;
  prefix: string;
  endpointOrigin?: string;
  region: string;
}

export interface EvidenceSinkConfig {
  sinks: EvidenceSinkKind[];
  artifactDir: string;
  repoDir: string;
  /** Git orphan branch or separate compliance repo target */
  gitBranch?: string;
  gitRemote?: string;
  /** Optional HTTPS push token (e.g. SEC23_EVIDENCE_GIT_TOKEN) passed ephemerally via http.extraHeader (never persisted to .git/config) */
  gitToken?: string;
  /**
   * When true (default in GitHub Actions `attest` job with `contents: read` & `persist-credentials: false`),
   * defers unauthenticated same-repo `origin` pushes cleanly to an isolated downstream `push_evidence_branch` job
   * instead of failing with `fatal: could not read Username`.
   */
  deferGitPushWhenUnauthenticated?: boolean;
  /** Cloud object storage target: s3://bucket/prefix, r2://bucket/prefix, gs://bucket/prefix, or https://... */
  bucketUrl?: string;
  s3Endpoint?: string;
  s3Region?: string;
  bucketPrefix?: string;
  accessKeyId?: string;
  secretAccessKey?: string;
  sessionToken?: string;
  gcsBearerToken?: string;
  objectLockMode?: "GOVERNANCE" | "COMPLIANCE";
  objectLockDays?: number;
  fetchImpl?: typeof fetch;
  now?: Date;
}

export interface EvidenceSinkDeliveryResult {
  sink: EvidenceSinkKind;
  ok: boolean;
  /** True when the `attest` job intentionally handed off same-repo Git push to a downstream isolated job (`contents: write`). */
  deferred?: boolean;
  location: string;
  error?: string;
}

function sha256Hex(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

function hmacSha256(key: string | Buffer, data: string): Buffer {
  return createHmac("sha256", key).update(data, "utf8").digest();
}

function encodeRfc3986Path(path: string): string {
  return path
    .split("/")
    .map((segment) =>
      encodeURIComponent(segment).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`),
    )
    .join("/");
}

/**
 * Parses `s3://`, `r2://`, `gs://`, or `https://` object-storage targets into a canonical
 * S3 / Cloudflare R2 / Google Cloud Storage configuration.
 */
export function parseEvidenceBucketTarget(params: {
  bucketUrl: string;
  s3Endpoint?: string;
  s3Region?: string;
  bucketPrefix?: string;
}): ParsedBucketTarget {
  const raw = params.bucketUrl.trim();
  const extraPrefix = (params.bucketPrefix ?? "").replace(/^\/+|\/+$/g, "");
  const combinePrefix = (a: string, b: string) => [a.replace(/^\/+|\/+$/g, ""), b].filter(Boolean).join("/");

  if (raw.startsWith("s3://")) {
    const rest = raw.slice("s3://".length);
    const [bucket, ...parts] = rest.split("/");
    if (!bucket) throw new Error(`Invalid S3 bucket URL: "${raw}"`);
    return {
      kind: "s3",
      bucket,
      prefix: combinePrefix(parts.join("/"), extraPrefix),
      endpointOrigin: params.s3Endpoint?.replace(/\/+$/, ""),
      region: params.s3Region?.trim() || "us-east-1",
    };
  }

  if (raw.startsWith("r2://")) {
    const rest = raw.slice("r2://".length);
    const [bucket, ...parts] = rest.split("/");
    if (!bucket) throw new Error(`Invalid R2 bucket URL: "${raw}"`);
    return {
      kind: "r2",
      bucket,
      prefix: combinePrefix(parts.join("/"), extraPrefix),
      endpointOrigin: params.s3Endpoint?.replace(/\/+$/, ""),
      region: params.s3Region?.trim() || "auto",
    };
  }

  if (raw.startsWith("gs://")) {
    const rest = raw.slice("gs://".length);
    const [bucket, ...parts] = rest.split("/");
    if (!bucket) throw new Error(`Invalid GCS bucket URL: "${raw}"`);
    return {
      kind: "gcs",
      bucket,
      prefix: combinePrefix(parts.join("/"), extraPrefix),
      endpointOrigin: params.s3Endpoint?.replace(/\/+$/, "") || "https://storage.googleapis.com",
      region: params.s3Region?.trim() || "auto",
    };
  }

  const parsed = new URL(raw);
  if (parsed.protocol !== "https:") {
    throw new Error(`Evidence bucket URL must use s3://, r2://, gs://, or https:// (got "${raw}").`);
  }
  const host = parsed.hostname.toLowerCase();
  const pathParts = parsed.pathname.replace(/^\/+|\/+$/g, "").split("/").filter(Boolean);

  if (host.endsWith(".r2.cloudflarestorage.com")) {
    const [bucket, ...rest] = pathParts;
    if (!bucket) throw new Error(`R2 HTTPS URL must include /<bucket> path: "${raw}"`);
    return {
      kind: "r2",
      bucket,
      prefix: combinePrefix(rest.join("/"), extraPrefix),
      endpointOrigin: parsed.origin,
      region: params.s3Region?.trim() || "auto",
    };
  }

  if (host === "storage.googleapis.com") {
    const [bucket, ...rest] = pathParts;
    if (!bucket) throw new Error(`GCS HTTPS URL must include /<bucket> path: "${raw}"`);
    return {
      kind: "gcs",
      bucket,
      prefix: combinePrefix(rest.join("/"), extraPrefix),
      endpointOrigin: parsed.origin,
      region: params.s3Region?.trim() || "auto",
    };
  }

  // Virtual-hosted AWS S3 URL: https://<bucket>.s3.<region>.amazonaws.com/<prefix>
  const s3HostMatch = /^([^.]+)\.s3(?:[.-]([a-z0-9-]+))?\.amazonaws\.com$/i.exec(host);
  if (s3HostMatch) {
    return {
      kind: "s3",
      bucket: s3HostMatch[1]!,
      prefix: combinePrefix(pathParts.join("/"), extraPrefix),
      endpointOrigin: parsed.origin,
      region: params.s3Region?.trim() || s3HostMatch[2] || "us-east-1",
    };
  }

  // Generic S3-compatible HTTPS endpoint: https://endpoint/<bucket>/<prefix>
  const [bucket, ...rest] = pathParts;
  if (!bucket) {
    throw new Error(`S3-compatible endpoint URL must include /<bucket> path: "${raw}"`);
  }
  return {
    kind: "s3",
    bucket,
    prefix: combinePrefix(rest.join("/"), extraPrefix),
    endpointOrigin: parsed.origin,
    region: params.s3Region?.trim() || "us-east-1",
  };
}

/**
 * Pure Node.js AWS Signature Version 4 (SigV4) request signer — zero external cloud SDKs.
 * Works identically for AWS S3, Cloudflare R2, and Google Cloud Storage S3-compat HMAC keys.
 */
export function buildSigV4PutHeaders(params: {
  url: URL;
  region: string;
  service?: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  payload: Buffer;
  contentType: string;
  extraHeaders?: Record<string, string>;
  now?: Date;
}): Record<string, string> {
  const service = params.service ?? "s3";
  const now = params.now ?? new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex(params.payload);

  const headerMap: Record<string, string> = {
    host: params.url.host,
    "content-type": params.contentType,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": amzDate,
    ...(params.sessionToken ? { "x-amz-security-token": params.sessionToken } : {}),
  };
  for (const [k, v] of Object.entries(params.extraHeaders ?? {})) {
    headerMap[k.toLowerCase()] = v.trim();
  }

  const sortedKeys = Object.keys(headerMap).sort();
  const canonicalHeaders = sortedKeys.map((k) => `${k}:${headerMap[k]}\n`).join("");
  const signedHeaders = sortedKeys.join(";");
  const canonicalUri = encodeRfc3986Path(params.url.pathname || "/");
  const canonicalQuery = Array.from(params.url.searchParams.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");

  const canonicalRequest = [
    "PUT",
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const credentialScope = `${dateStamp}/${params.region}/${service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join("\n");

  const kDate = hmacSha256(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, params.region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, "aws4_request");
  const signature = createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");

  const authorization = `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const out: Record<string, string> = {
    "Content-Type": params.contentType,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": amzDate,
    Authorization: authorization,
    ...(params.sessionToken ? { "x-amz-security-token": params.sessionToken } : {}),
    ...(params.extraHeaders ?? {}),
  };
  return out;
}

/**
 * Uploads an encrypted `.23sec-vault.enc` bundle directly to AWS S3, Cloudflare R2,
 * or Google Cloud Storage (via OAuth2/Workload Identity Bearer token OR S3-compat HMAC SigV4).
 */
export async function pushEvidenceVaultToBucket(params: {
  target: ParsedBucketTarget;
  objectKey: string;
  vaultBytes: Buffer;
  accessKeyId?: string;
  secretAccessKey?: string;
  sessionToken?: string;
  gcsBearerToken?: string;
  objectLockMode?: "GOVERNANCE" | "COMPLIANCE";
  objectLockDays?: number;
  fetchImpl?: typeof fetch;
  now?: Date;
}): Promise<EvidenceSinkDeliveryResult> {
  const fetchImpl = params.fetchImpl ?? fetch;
  const now = params.now ?? new Date();
  const fullKey = [params.target.prefix, params.objectKey.replace(/^\/+/, "")]
    .filter(Boolean)
    .join("/");

  // Google Cloud Storage JSON upload API via OAuth2 / Workload Identity Federation Bearer token
  if (params.target.kind === "gcs" && params.gcsBearerToken?.trim()) {
    const uploadUrl = new URL(
      `https://storage.googleapis.com/upload/storage/v1/b/${encodeURIComponent(params.target.bucket)}/o`,
    );
    uploadUrl.searchParams.set("uploadType", "media");
    uploadUrl.searchParams.set("name", fullKey);
    const res = await fetchImpl(uploadUrl.toString(), {
      method: "POST",
      headers: {
        Authorization: `Bearer ${params.gcsBearerToken.trim()}`,
        "Content-Type": "application/json",
      },
      body: new Uint8Array(params.vaultBytes),
    });
    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      return {
        sink: "gcs",
        ok: false,
        location: `gs://${params.target.bucket}/${fullKey}`,
        error: `GCS upload failed (HTTP ${res.status}): ${errText.slice(0, 200)}`,
      };
    }
    return {
      sink: "gcs",
      ok: true,
      location: `gs://${params.target.bucket}/${fullKey}`,
    };
  }

  // AWS S3, Cloudflare R2, or GCS S3-compatible HMAC via AWS SigV4
  const accessKeyId = params.accessKeyId?.trim();
  const secretAccessKey = params.secretAccessKey?.trim();
  if (!accessKeyId || !secretAccessKey) {
    return {
      sink: params.target.kind,
      ok: false,
      location: `${params.target.kind}://${params.target.bucket}/${fullKey}`,
      error: `Missing bucket credentials for ${params.target.kind.toUpperCase()} (set SEC23_EVIDENCE_ACCESS_KEY_ID & SEC23_EVIDENCE_SECRET_ACCESS_KEY, or SEC23_EVIDENCE_GCS_TOKEN for GCS).`,
    };
  }

  let putUrl: URL;
  if (params.target.kind === "r2") {
    if (!params.target.endpointOrigin) {
      return {
        sink: "r2",
        ok: false,
        location: `r2://${params.target.bucket}/${fullKey}`,
        error:
          "Cloudflare R2 requires SEC23_EVIDENCE_S3_ENDPOINT (e.g. https://<account_id>.r2.cloudflarestorage.com).",
      };
    }
    putUrl = new URL(`/${encodeURIComponent(params.target.bucket)}/${encodeRfc3986Path(fullKey)}`, params.target.endpointOrigin);
  } else if (params.target.kind === "gcs") {
    const base = params.target.endpointOrigin || "https://storage.googleapis.com";
    putUrl = new URL(`/${encodeURIComponent(params.target.bucket)}/${encodeRfc3986Path(fullKey)}`, base);
  } else if (params.target.endpointOrigin) {
    const baseUrl = new URL(params.target.endpointOrigin);
    if (baseUrl.hostname.toLowerCase().startsWith(`${params.target.bucket.toLowerCase()}.`)) {
      putUrl = new URL(`/${encodeRfc3986Path(fullKey)}`, baseUrl.origin);
    } else {
      putUrl = new URL(`/${encodeURIComponent(params.target.bucket)}/${encodeRfc3986Path(fullKey)}`, baseUrl.origin);
    }
  } else {
    putUrl = new URL(
      `https://${params.target.bucket}.s3.${params.target.region}.amazonaws.com/${encodeRfc3986Path(fullKey)}`,
    );
  }

  const extraHeaders: Record<string, string> = {};
  if (params.objectLockMode && params.objectLockDays && params.objectLockDays > 0 && params.target.kind === "s3") {
    const retainUntil = new Date(now.getTime() + params.objectLockDays * 86_400_000).toISOString();
    extraHeaders["x-amz-object-lock-mode"] = params.objectLockMode;
    extraHeaders["x-amz-object-lock-retain-until-date"] = retainUntil;
    extraHeaders["Content-MD5"] = createHash("md5").update(params.vaultBytes).digest("base64");
  }

  const headers = buildSigV4PutHeaders({
    url: putUrl,
    region: params.target.region,
    accessKeyId,
    secretAccessKey,
    sessionToken: params.sessionToken,
    payload: params.vaultBytes,
    contentType: "application/json",
    extraHeaders,
    now,
  });

  const res = await fetchImpl(putUrl.toString(), {
    method: "PUT",
    headers,
    body: new Uint8Array(params.vaultBytes),
  });

  const canonicalLoc = `${params.target.kind}://${params.target.bucket}/${fullKey}`;
  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    return {
      sink: params.target.kind,
      ok: false,
      location: canonicalLoc,
      error: `${params.target.kind.toUpperCase()} PUT failed (HTTP ${res.status}): ${errText.slice(0, 200)}`,
    };
  }

  return {
    sink: params.target.kind,
    ok: true,
    location: canonicalLoc,
  };
}

/**
 * Commits an encrypted `.23sec-vault.enc` file into an isolated orphan Git branch
 * (`23sec-evidence`) using pure Git plumbing — zero working-tree mutations, works
 * identically across GitHub, GitLab, Bitbucket, Azure DevOps, Jenkins, and bare Git.
 */
function buildEphemeralGitAuthArgs(repoDir: string, remote: string, gitToken?: string): string[] {
  const token = gitToken?.trim();
  if (!token) return [];
  let remoteUrl = remote;
  if (!/^https?:\/\//i.test(remoteUrl)) {
    const res = spawnSync("git", ["-c", "safe.directory=*", "remote", "get-url", remote], {
      cwd: repoDir,
      encoding: "utf8",
    });
    if (res.status === 0) remoteUrl = res.stdout.trim();
  }
  const lower = remoteUrl.toLowerCase();
  const user = lower.includes("gitlab")
    ? "oauth2"
    : lower.includes("bitbucket")
      ? "x-token-auth"
      : lower.includes("dev.azure.com") || lower.includes("visualstudio.com")
        ? "pat"
        : "x-access-token";
  const basic = Buffer.from(`${user}:${token}`, "utf8").toString("base64");
  return ["-c", `http.extraHeader=Authorization: Basic ${basic}`];
}

export function pushEvidenceVaultToGitBranch(params: {
  repoDir: string;
  branch: string;
  remote?: string;
  gitToken?: string;
  objectPath: string;
  vaultBytes: Buffer;
  commitMessage: string;
  push?: boolean;
}): EvidenceSinkDeliveryResult {
  const safeBranch = params.branch.trim() || "23sec-evidence";
  const remote = params.remote?.trim() || "origin";
  const authArgs = buildEphemeralGitAuthArgs(params.repoDir, remote, params.gitToken);
  const redactToken = (msg: string) =>
    params.gitToken?.trim() ? msg.split(params.gitToken.trim()).join("[REDACTED]") : msg;
  const git = (args: string[], input?: Buffer | string) =>
    execFileSync("git", ["-c", "safe.directory=*", ...args], {
      cwd: params.repoDir,
      input,
      encoding: "utf8",
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: "23Security Evidence Bot",
        GIT_AUTHOR_EMAIL: "evidence-bot@23security.io",
        GIT_COMMITTER_NAME: "23Security Evidence Bot",
        GIT_COMMITTER_EMAIL: "evidence-bot@23security.io",
      },
      stdio: ["pipe", "pipe", "pipe"],
    }).trim();

  try {
    // 1. Store encrypted vault blob in Git object DB
    const blobSha = git(["hash-object", "-w", "--stdin"], params.vaultBytes);

    // 2. Try fetching existing orphan evidence branch if remote exists (non-fatal on first run)
    if (params.push !== false) {
      spawnSync(
        "git",
        ["-c", "safe.directory=*", ...authArgs, "fetch", remote, `${safeBranch}:refs/heads/${safeBranch}`],
        {
          cwd: params.repoDir,
          stdio: "ignore",
        },
      );
    }

    const parentProbe = spawnSync("git", ["-c", "safe.directory=*", "rev-parse", "--verify", `refs/heads/${safeBranch}`], {
      cwd: params.repoDir,
      encoding: "utf8",
    });
    const parentSha = parentProbe.status === 0 ? parentProbe.stdout.trim() : undefined;

    // 3. Build flat/nested tree using a temporary GIT_INDEX_FILE so the repo working tree & index stay untouched
    const tmpIndex = join(params.repoDir, ".git", `23sec-evidence-index-${Date.now()}-${Math.random().toString(16).slice(2)}`);
    const indexEnv = {
      ...process.env,
      GIT_INDEX_FILE: tmpIndex,
      GIT_AUTHOR_NAME: "23Security Evidence Bot",
      GIT_AUTHOR_EMAIL: "evidence-bot@23security.io",
      GIT_COMMITTER_NAME: "23Security Evidence Bot",
      GIT_COMMITTER_EMAIL: "evidence-bot@23security.io",
    };

    try {
      if (parentSha) {
        execFileSync("git", ["-c", "safe.directory=*", "read-tree", parentSha], {
          cwd: params.repoDir,
          env: indexEnv,
          stdio: ["ignore", "pipe", "pipe"],
        });
      }
      execFileSync(
        "git",
        ["-c", "safe.directory=*", "update-index", "--add", "--cacheinfo", `100644,${blobSha},${params.objectPath}`],
        { cwd: params.repoDir, env: indexEnv, stdio: ["ignore", "pipe", "pipe"] },
      );
      const treeSha = execFileSync("git", ["-c", "safe.directory=*", "write-tree"], {
        cwd: params.repoDir,
        env: indexEnv,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      }).trim();

      const commitArgs = ["commit-tree", treeSha, ...(parentSha ? ["-p", parentSha] : []), "-m", params.commitMessage];
      const commitSha = execFileSync("git", ["-c", "safe.directory=*", ...commitArgs], {
        cwd: params.repoDir,
        env: indexEnv,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      }).trim();

      execFileSync("git", ["-c", "safe.directory=*", "update-ref", `refs/heads/${safeBranch}`, commitSha], {
        cwd: params.repoDir,
        stdio: ["ignore", "pipe", "pipe"],
      });

      if (params.push !== false) {
        execFileSync(
          "git",
          ["-c", "safe.directory=*", ...authArgs, "push", remote, `refs/heads/${safeBranch}:refs/heads/${safeBranch}`],
          {
            cwd: params.repoDir,
            stdio: ["ignore", "pipe", "pipe"],
          },
        );
      }

      return {
        sink: "git",
        ok: true,
        location: `${remote}#${safeBranch}:${params.objectPath}@${commitSha.slice(0, 12)}`,
      };
    } finally {
      spawnSync("rm", ["-f", tmpIndex], { stdio: "ignore" });
    }
  } catch (err) {
    return {
      sink: "git",
      ok: false,
      location: `${remote}#${safeBranch}:${params.objectPath}`,
      error: redactToken(err instanceof Error ? err.message : String(err)),
    };
  }
}

/**
 * Delivers a crypto-sealed `.23sec-vault.enc` bundle to all configured sinks:
 * local private CI artifact, Git orphan branch / dedicated compliance repo, and/or S3/R2/GCS bucket.
 * Enforces encryption whenever pushing to remote Git or cloud object storage.
 */
export async function deliverEvidenceVaultToSinks(params: {
  envelope: SealedEvidenceVaultEnvelope;
  generatedKeyPair?: MlKem768EvidenceKeyPair;
  config: EvidenceSinkConfig;
  runTag: string;
}): Promise<EvidenceSinkDeliveryResult[]> {
  const results: EvidenceSinkDeliveryResult[] = [];
  const vaultJson = `${JSON.stringify(params.envelope, null, 2)}\n`;
  const vaultBytes = Buffer.from(vaultJson, "utf8");
  const datePart = params.envelope.capturedAt.slice(0, 10);
  const safeTag = params.runTag.replace(/[^a-zA-Z0-9._-]/g, "_");
  const relativeObjectPath = `evidence/${params.envelope.companySlug}/${datePart}/${safeTag}.23sec-vault.enc`;

  const uniqueSinks = Array.from(new Set<EvidenceSinkKind>(["artifact", ...params.config.sinks]));
  const hasRemoteSink = uniqueSinks.some((s) => s !== "artifact");
  if (hasRemoteSink && params.envelope.encryptionAlg === "NONE") {
    throw new Error(
      "Zero-leakage policy violation: refusing to push an unencrypted evidence vault to Git or cloud object storage.",
    );
  }

  for (const sink of uniqueSinks) {
    if (sink === "artifact") {
      mkdirSync(params.config.artifactDir, { recursive: true });
      const vaultPath = join(params.config.artifactDir, "evidence-vault.23sec-vault.enc");
      writeFileSync(vaultPath, vaultBytes);
      if (params.generatedKeyPair) {
        writeFileSync(
          join(params.config.artifactDir, "evidence-decryption-key.jwk"),
          `${JSON.stringify(params.generatedKeyPair, null, 2)}\n`,
          "utf8",
        );
      }
      results.push({ sink: "artifact", ok: true, location: vaultPath });
    } else if (sink === "git") {
      const targetBranch = params.config.gitBranch ?? "23sec-evidence";
      const targetRemote = params.config.gitRemote?.trim() || "origin";
      if (
        params.config.deferGitPushWhenUnauthenticated &&
        !params.config.gitToken?.trim() &&
        targetRemote === "origin"
      ) {
        const extraHeaderProbe = spawnSync(
          "git",
          ["-c", "safe.directory=*", "config", "--local", "--get-regexp", "http\\..*\\.extraheader"],
          { cwd: params.config.repoDir, encoding: "utf8" },
        );
        const remoteUrlProbe = spawnSync(
          "git",
          ["-c", "safe.directory=*", "remote", "get-url", "origin"],
          { cwd: params.config.repoDir, encoding: "utf8" },
        );
        const hasPersistedHeader = extraHeaderProbe.status === 0 && Boolean(extraHeaderProbe.stdout?.trim());
        const remoteUrl = (remoteUrlProbe.stdout ?? "").trim();
        const isUnauthHttps = /^https?:\/\/[^@/]+@/i.test(remoteUrl) === false && /^https?:\/\//i.test(remoteUrl);
        if (!hasPersistedHeader && isUnauthHttps) {
          results.push({
            sink: "git",
            ok: true,
            deferred: true,
            location: `origin#${targetBranch}:${relativeObjectPath}`,
          });
          continue;
        }
      }
      results.push(
        pushEvidenceVaultToGitBranch({
          repoDir: params.config.repoDir,
          branch: targetBranch,
          remote: targetRemote,
          gitToken: params.config.gitToken,
          objectPath: relativeObjectPath,
          vaultBytes,
          commitMessage: `chore(23security): seal encrypted compliance evidence (${params.envelope.commitSha.slice(0, 10)})`,
        }),
      );
    } else if (sink === "s3" || sink === "r2" || sink === "gcs") {
      if (!params.config.bucketUrl) {
        results.push({
          sink,
          ok: false,
          location: `${sink}://unconfigured`,
          error: `Sink "${sink}" requested without SEC23_EVIDENCE_BUCKET_URL / --evidence-bucket-url.`,
        });
        continue;
      }
      const target = parseEvidenceBucketTarget({
        bucketUrl: params.config.bucketUrl,
        s3Endpoint: params.config.s3Endpoint,
        s3Region: params.config.s3Region,
        bucketPrefix: params.config.bucketPrefix,
      });
      results.push(
        await pushEvidenceVaultToBucket({
          target,
          objectKey: relativeObjectPath,
          vaultBytes,
          accessKeyId: params.config.accessKeyId,
          secretAccessKey: params.config.secretAccessKey,
          sessionToken: params.config.sessionToken,
          gcsBearerToken: params.config.gcsBearerToken,
          objectLockMode: params.config.objectLockMode,
          objectLockDays: params.config.objectLockDays,
          fetchImpl: params.config.fetchImpl,
          now: params.config.now,
        }),
      );
    }
  }

  return results;
}
