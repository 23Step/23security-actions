import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { extname } from "node:path";
import { blake3 } from "@noble/hashes/blake3.js";
import type { RepoFileEntry, RepoSnapshot } from "./repo-reader.js";
import { gitSafeDirArgs } from "./security-utils.js";

export const SNAPSHOT_START_MARKER = "<<<23SEC_SNAPSHOT_START>>>" as const;
export const SNAPSHOT_END_MARKER = "<<<23SEC_SNAPSHOT_END>>>" as const;

const IGNORED_DIRS = new Set([
  ".git",
  ".23security-runner",
  ".23security-artifacts",
  "node_modules",
  "dist",
  "dist-web",
  "dist-pages",
  "build",
  "out",
  ".next",
  ".nuxt",
  ".wrangler",
  "vendor",
  "target",
  "__pycache__",
  ".venv",
  "coverage",
  "playwright-report",
  "test-results",
]);

const SKIPPED_FILENAMES = new Set([
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "cargo.lock",
  "poetry.lock",
  "composer.lock",
  "gemfile.lock",
]);

const SECRET_FILE_PATTERNS: readonly RegExp[] = [
  /^\.env(?:\..+)?$/i,
  /\.dev\.vars(?:\..+)?$/i,
  /\.(?:pem|key|p12|pfx|jks|keystore)$/i,
  /^id_(?:rsa|ed25519|ecdsa)/i,
  /(?:^|\.)secrets?\.(?:json|ya?ml|toml|txt)$/i,
  /^\.npmrc$/i,
  /^\.netrc$/i,
];

const TEXT_EXTENSIONS = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
  ".py", ".go", ".rs", ".java", ".kt", ".rb", ".php", ".cs", ".swift",
  ".sql", ".graphql", ".proto",
  ".json", ".jsonc", ".yaml", ".yml", ".toml", ".xml",
  ".sh", ".bash", ".zsh", ".dockerfile",
  ".tf", ".tfvars", ".hcl",
  ".html", ".css", ".scss", ".md",
]);

export interface GitSnapshotOptions {
  rootDir: string;
  /** Git revision to read from object storage (defaults to "HEAD"). */
  commitRef?: string;
  maxFileBytes?: number;
  maxTotalBytes?: number;
  maxFiles?: number;
}

export interface GitRepoSnapshot extends RepoSnapshot {
  commitSha: string;
  treeSha: string;
  /** Exact deterministic snapshot text placed between SNAPSHOT_START_MARKER and SNAPSHOT_END_MARKER. */
  snapshotPromptBody: string;
  /** Exact JSON-string-escaped UTF-8 bytes of `snapshotPromptBody` (without surrounding quotes). */
  snapshotJsonEscapedBytes: Buffer;
  /** Unblinded SHA-256 digest (`sha256:<hex>`) of `snapshotJsonEscapedBytes`. */
  snapshotSha256: string;
  /** Deterministic SHA-256 digest over `(relativePath, blobSha, bytes)` of included files. */
  fileManifestSha256: string;
}

export interface SnapshotCommitmentOpening {
  version: "23sec.snapshot-opening.v1";
  alg: "blake3" | "sha256";
  modelId: string;
  scoreIdentifier: string;
  commitSha: string;
  treeSha: string;
  snapshotCommitment: string;
  snapshotByteLength: number;
  transcriptRange: [number, number];
  blinderHex: string;
}

export interface GitAuditVerificationResult {
  valid: boolean;
  commitSha: string;
  treeSha: string;
  branchChecked?: string;
  computedCommitment: string;
  expectedCommitment: string;
  computedByteLength: number;
  checks: {
    commitExists: boolean;
    branchAncestor: boolean;
    treeShaMatches: boolean;
    snapshotByteLengthMatches: boolean;
    snapshotCommitmentMatches: boolean;
  };
  errors: string[];
}

interface GitCandidate {
  relativePath: string;
  blobSha: string;
  bytes: number;
  tier: 0 | 1 | 2;
  group: string;
}

function classifyCandidateTier(relativePath: string, lowerName: string, ext: string): 0 | 1 | 2 {
  const isTestOrDoc =
    /(?:^|\/)(?:tests?|__tests__|migrations|docs|examples|demos|public|assets)\//i.test(relativePath) ||
    /\.(?:test|spec)\.[^.]+$/i.test(lowerName) ||
    /^test_/.test(lowerName) ||
    /_test\.[^.]+$/.test(lowerName) ||
    ext === ".md" ||
    ext === ".html" ||
    ext === ".css" ||
    ext === ".scss";
  if (isTestOrDoc) return 2;

  const isUiOrScript =
    ext === ".tsx" ||
    ext === ".jsx" ||
    /(?:^|\/)(?:web|components|pages|ui|locales|i18n|scripts)\//i.test(relativePath);
  if (isUiOrScript) return 1;

  return 0;
}

function roundRobinByDirectoryGroup(items: readonly GitCandidate[]): GitCandidate[] {
  const groups = new Map<string, GitCandidate[]>();
  const sorted = [...items].sort((a, b) => a.relativePath.localeCompare(b.relativePath));
  for (const item of sorted) {
    const bucket = groups.get(item.group);
    if (bucket) {
      bucket.push(item);
    } else {
      groups.set(item.group, [item]);
    }
  }
  const queues = [...groups.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, q]) => q);

  const ordered: GitCandidate[] = [];
  let active = true;
  while (active) {
    active = false;
    for (const queue of queues) {
      const next = queue.shift();
      if (next) {
        ordered.push(next);
        active = true;
      }
    }
  }
  return ordered;
}

function runGitText(cwd: string, args: string[]): string {
  return execFileSync("git", [...gitSafeDirArgs(cwd), ...args], {
    cwd,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

/**
 * Formats the exact deterministic repository snapshot string embedded between
 * `<<<23SEC_SNAPSHOT_START>>>` and `<<<23SEC_SNAPSHOT_END>>>` inside LLM prompts.
 * Any embedded sentinel markers inside repository source files are neutrally escaped so
 * untrusted repo files can never forge marker boundaries.
 */
export function formatSnapshotPromptBody(entries: readonly RepoFileEntry[]): string {
  const escapeSentinels = (s: string): string =>
    s
      .replaceAll(SNAPSHOT_START_MARKER, "<<<23SEC_SNAPSHOT_START_ESCAPED>>>")
      .replaceAll(SNAPSHOT_END_MARKER, "<<<23SEC_SNAPSHOT_END_ESCAPED>>>");

  return entries
    .map((e) => `--- FILE: ${escapeSentinels(e.relativePath)} ---\n${escapeSentinels(e.content)}`)
    .join("\n");
}

export function composePromptSnapshotBody(
  snapshotPromptBody: string,
  sandboxTranscriptBody?: string,
): string {
  if (!sandboxTranscriptBody || sandboxTranscriptBody.trim().length === 0) {
    return snapshotPromptBody;
  }
  const safeTranscript = sandboxTranscriptBody
    .replaceAll(SNAPSHOT_START_MARKER, "<<<23SEC_SNAPSHOT_START_ESCAPED>>>")
    .replaceAll(SNAPSHOT_END_MARKER, "<<<23SEC_SNAPSHOT_END_ESCAPED>>>");
  return `${snapshotPromptBody}\n\n<<<23SEC_TOOL_TRANSCRIPT_START>>>\n${safeTranscript}\n<<<23SEC_TOOL_TRANSCRIPT_END>>>`;
}

/**
 * Returns the exact UTF-8 byte sequence that appears between `<<<23SEC_SNAPSHOT_START>>>`
 * and `<<<23SEC_SNAPSHOT_END>>>` inside a JSON-encoded prompt string.
 */
export function encodeSnapshotForJsonPrompt(snapshotPromptBody: string): Buffer {
  const jsonQuoted = JSON.stringify(snapshotPromptBody);
  return Buffer.from(jsonQuoted.slice(1, -1), "utf8");
}

/**
 * Computes TLSNotary's `PlaintextHash` commitment (`H(msg || blinder)`),
 * matching `tlsn-core/src/transcript/hash.rs` byte-for-byte for both `blake3` and `sha256`.
 */
export function computeBlindedSha256Commitment(msg: Buffer | Uint8Array, blinder: Buffer | Uint8Array): string {
  const digest = createHash("sha256").update(msg).update(blinder).digest("hex");
  return `sha256:${digest}`;
}

export function computeBlindedBlake3Commitment(msg: Buffer | Uint8Array, blinder: Buffer | Uint8Array): string {
  const combined = new Uint8Array(msg.byteLength + blinder.byteLength);
  combined.set(msg, 0);
  combined.set(blinder, msg.byteLength);
  const digest = Buffer.from(blake3(combined)).toString("hex");
  return `blake3:${digest}`;
}

export function computeBlindedCommitment(
  alg: "blake3" | "sha256",
  msg: Buffer | Uint8Array,
  blinder: Buffer | Uint8Array,
): string {
  return alg === "blake3"
    ? computeBlindedBlake3Commitment(msg, blinder)
    : computeBlindedSha256Commitment(msg, blinder);
}

/**
 * Reads a repository strictly from committed Git object storage (`commitSha^{tree}`).
 * Never executes hooks or scripts, never follows symlinks or submodules, and never includes
 * dirty or untracked working-tree files — guaranteeing 100% reproducible hashes across
 * GitHub, GitLab, Bitbucket, Azure DevOps, Gitea, and self-hosted Git.
 */
export function readGitTreeReadOnly(options: GitSnapshotOptions): GitRepoSnapshot {
  const maxFileBytes = options.maxFileBytes ?? 48 * 1024;
  const maxTotalBytes = options.maxTotalBytes ?? 256 * 1024;
  const maxFiles = options.maxFiles ?? 400;
  const commitRef = options.commitRef ?? "HEAD";

  const commitSha = runGitText(options.rootDir, ["rev-parse", "--verify", `${commitRef}^{commit}`]);
  if (!/^[a-f0-9]{40}$/.test(commitSha)) {
    throw new Error(`Invalid Git commit SHA resolved for "${commitRef}": "${commitSha}"`);
  }

  const treeSha = runGitText(options.rootDir, ["rev-parse", "--verify", `${commitSha}^{tree}`]);
  if (!/^[a-f0-9]{40}$/.test(treeSha)) {
    throw new Error(`Invalid Git tree SHA resolved for "${commitSha}": "${treeSha}"`);
  }

  const lsTreeRaw = execFileSync("git", [...gitSafeDirArgs(options.rootDir), "ls-tree", "-r", "-z", "--long", commitSha], {
    cwd: options.rootDir,
    maxBuffer: 128 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });

  const tiers: [GitCandidate[], GitCandidate[], GitCandidate[]] = [[], [], []];
  let skippedSecretFiles = 0;
  let skippedBinaryOrLargeFiles = 0;

  let start = 0;
  while (start < lsTreeRaw.length) {
    const nul = lsTreeRaw.indexOf(0, start);
    const end = nul === -1 ? lsTreeRaw.length : nul;
    if (end > start) {
      const record = lsTreeRaw.subarray(start, end).toString("utf8");
      const tabIdx = record.indexOf("\t");
      if (tabIdx !== -1) {
        const meta = record.slice(0, tabIdx).trim().split(/\s+/);
        const relPath = record.slice(tabIdx + 1).replace(/\\/g, "/");
        const mode = meta[0] ?? "";
        const objType = meta[1] ?? "";
        const blobSha = meta[2] ?? "";
        const sizeStr = meta[3] ?? "-";

        // Only regular committed files (100644 / 100755); reject symlinks (120000) & submodules (160000)
        if (objType !== "blob" || (mode !== "100644" && mode !== "100755")) {
          skippedBinaryOrLargeFiles += 1;
        } else {
          const segments = relPath.split("/");
          const fileName = segments[segments.length - 1] ?? "";
          const dirSegments = segments.slice(0, -1);

          if (dirSegments.some((d) => IGNORED_DIRS.has(d))) {
            // Ignored directory
          } else if (SECRET_FILE_PATTERNS.some((re) => re.test(fileName))) {
            skippedSecretFiles += 1;
          } else {
            const lowerName = fileName.toLowerCase();
            const ext = extname(fileName).toLowerCase();
            const size = Number.parseInt(sizeStr, 10);

            if (
              SKIPPED_FILENAMES.has(lowerName) ||
              lowerName.endsWith(".min.js") ||
              lowerName.endsWith(".min.css") ||
              lowerName.includes(".generated.") ||
              (!TEXT_EXTENSIONS.has(ext) && lowerName !== "dockerfile" && lowerName !== "makefile") ||
              !Number.isFinite(size) ||
              size > maxFileBytes
            ) {
              skippedBinaryOrLargeFiles += 1;
            } else {
              const group = dirSegments.slice(0, 2).join("/") || ".";
              const tier = classifyCandidateTier(relPath, lowerName, ext);
              tiers[tier].push({
                relativePath: relPath,
                blobSha,
                bytes: size,
                tier,
                group,
              });
            }
          }
        }
      }
    }
    if (nul === -1) break;
    start = nul + 1;
  }

  const orderedCandidates = [
    ...roundRobinByDirectoryGroup(tiers[0]),
    ...roundRobinByDirectoryGroup(tiers[1]),
    ...roundRobinByDirectoryGroup(tiers[2]),
  ];

  // Filter candidate budget up front before streaming blobs
  const selectedCandidates: GitCandidate[] = [];
  let tentativeBytes = 0;
  for (const cand of orderedCandidates) {
    if (selectedCandidates.length >= maxFiles) {
      skippedBinaryOrLargeFiles += 1;
      continue;
    }
    if (tentativeBytes + cand.bytes > maxTotalBytes) {
      skippedBinaryOrLargeFiles += 1;
      continue;
    }
    selectedCandidates.push(cand);
    tentativeBytes += cand.bytes;
  }

  // Stream all selected blobs in a single `git cat-file --batch` invocation
  const entries: RepoFileEntry[] = [];
  const manifestLines: string[] = [];
  let totalBytesAnalyzed = 0;

  if (selectedCandidates.length > 0) {
    const batchInput = `${selectedCandidates.map((c) => c.blobSha).join("\n")}\n`;
    const batchRes = spawnSync("git", [...gitSafeDirArgs(options.rootDir), "cat-file", "--batch"], {
      cwd: options.rootDir,
      input: batchInput,
      maxBuffer: 256 * 1024 * 1024,
    });
    if (batchRes.status !== 0) {
      throw new Error(`git cat-file --batch failed: ${batchRes.stderr?.toString("utf8") ?? "unknown error"}`);
    }
    const rawOut = batchRes.stdout as Buffer;
    let offset = 0;

    for (const cand of selectedCandidates) {
      const nlIdx = rawOut.indexOf(0x0a, offset);
      if (nlIdx === -1) {
        throw new Error(`Truncated git cat-file --batch header for ${cand.relativePath}`);
      }
      const header = rawOut.subarray(offset, nlIdx).toString("utf8").trim();
      const parts = header.split(" ");
      if (parts[1] !== "blob") {
        throw new Error(`Unexpected git object header for ${cand.relativePath}: ${header}`);
      }
      const blobSize = Number.parseInt(parts[2] ?? "0", 10);
      const contentStart = nlIdx + 1;
      const contentEnd = contentStart + blobSize;
      const blobBuf = rawOut.subarray(contentStart, contentEnd);
      offset = contentEnd + 1; // skip trailing LF after blob payload

      if (blobBuf.includes(0)) {
        skippedBinaryOrLargeFiles += 1;
        continue;
      }

      entries.push({
        relativePath: cand.relativePath,
        bytes: blobBuf.byteLength,
        content: blobBuf.toString("utf8"),
      });
      manifestLines.push(`${cand.relativePath}\t${cand.blobSha}\t${blobBuf.byteLength}`);
      totalBytesAnalyzed += blobBuf.byteLength;
    }
  }

  const snapshotPromptBody = formatSnapshotPromptBody(entries);
  const snapshotJsonEscapedBytes = encodeSnapshotForJsonPrompt(snapshotPromptBody);
  const snapshotSha256 = `sha256:${createHash("sha256").update(snapshotJsonEscapedBytes).digest("hex")}`;
  const fileManifestSha256 = `sha256:${createHash("sha256").update(manifestLines.join("\n"), "utf8").digest("hex")}`;

  return {
    commitSha,
    treeSha,
    filesAnalyzed: entries.length,
    totalBytesAnalyzed,
    skippedSecretFiles,
    skippedBinaryOrLargeFiles,
    entries,
    snapshotPromptBody,
    snapshotJsonEscapedBytes,
    snapshotSha256,
    fileManifestSha256,
  };
}

/**
 * Deterministic `<1s` offline auditor check (`23sec-verify --verify-git`).
 * Proves:
 *  1. `commitSha` exists in the inspected Git repository.
 *  2. If `branch` is given, `commitSha` is an ancestor of `branch` (blocks fake side-branch commits).
 *  3. `commitSha^{tree} === treeSha`.
 *  4. Reconstructing the deterministic Git tree snapshot + applying `opening.blinderHex` reproduces
 *     the exact zkTLS-verified `expectedSnapshotCommitment` (`SHA256(snapshotJsonBytes || blinder)`).
 */
export function verifyGitRepositoryAgainstOpening(params: {
  repoDir: string;
  commitSha: string;
  treeSha: string;
  expectedSnapshotCommitment: string;
  expectedSnapshotByteLength?: number;
  opening: SnapshotCommitmentOpening;
  branch?: string;
  sandboxTranscriptBody?: string;
}): GitAuditVerificationResult {
  const errors: string[] = [];
  let commitExists = false;
  let branchAncestor = !params.branch;
  let treeShaMatches = false;
  let snapshotByteLengthMatches = false;
  let snapshotCommitmentMatches = false;
  let computedCommitment = "";
  let computedByteLength = 0;

  try {
    const resolvedCommit = runGitText(params.repoDir, ["rev-parse", "--verify", `${params.commitSha}^{commit}`]);
    commitExists = resolvedCommit === params.commitSha;
    if (!commitExists) {
      errors.push(`Commit ${params.commitSha} could not be resolved in ${params.repoDir}.`);
    }
  } catch (err) {
    errors.push(`Commit ${params.commitSha} not found in Git repository: ${err instanceof Error ? err.message : String(err)}`);
  }

  if (commitExists && params.branch) {
    const anc = spawnSync("git", [...gitSafeDirArgs(params.repoDir), "merge-base", "--is-ancestor", params.commitSha, params.branch], {
      cwd: params.repoDir,
      stdio: "ignore",
    });
    branchAncestor = anc.status === 0;
    if (!branchAncestor) {
      errors.push(
        `Anti-cheating violation: commit ${params.commitSha} is NOT an ancestor of branch "${params.branch}" (possible fake side-branch).`,
      );
    }
  }

  if (commitExists) {
    try {
      const snapshot = readGitTreeReadOnly({
        rootDir: params.repoDir,
        commitRef: params.commitSha,
      });

      treeShaMatches = snapshot.treeSha === params.treeSha;
      if (!treeShaMatches) {
        errors.push(`Git treeSha mismatch (expected ${params.treeSha}, resolved ${snapshot.treeSha}).`);
      }

      const composedBody = composePromptSnapshotBody(
        snapshot.snapshotPromptBody,
        params.sandboxTranscriptBody,
      );
      const encodedBytes = encodeSnapshotForJsonPrompt(composedBody);

      computedByteLength = encodedBytes.byteLength;
      const expectedLen = params.expectedSnapshotByteLength ?? params.opening.snapshotByteLength;
      snapshotByteLengthMatches = computedByteLength === expectedLen;
      if (!snapshotByteLengthMatches) {
        errors.push(
          `Snapshot byte length mismatch (expected ${expectedLen} bytes, reconstructed ${computedByteLength} bytes).`,
        );
      }

      if (!/^[a-f0-9]{32}$/i.test(params.opening.blinderHex)) {
        errors.push(`Invalid opening blinderHex (expected 32 hex chars / 16 bytes).`);
      } else {
        const blinder = Buffer.from(params.opening.blinderHex, "hex");
        const alg = params.expectedSnapshotCommitment.startsWith("blake3:")
          ? "blake3"
          : params.opening.alg === "blake3"
            ? "blake3"
            : "sha256";
        computedCommitment = computeBlindedCommitment(alg, encodedBytes, blinder);
        snapshotCommitmentMatches = computedCommitment === params.expectedSnapshotCommitment;
        if (!snapshotCommitmentMatches) {
          errors.push(
            `Cryptographic snapshot commitment mismatch (expected ${params.expectedSnapshotCommitment}, computed ${computedCommitment}) — prompt input did not match committed Git tree.`,
          );
        }
      }
    } catch (err) {
      errors.push(`Failed to reconstruct Git snapshot: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const valid =
    commitExists &&
    branchAncestor &&
    treeShaMatches &&
    snapshotByteLengthMatches &&
    snapshotCommitmentMatches;

  return {
    valid,
    commitSha: params.commitSha,
    treeSha: params.treeSha,
    ...(params.branch ? { branchChecked: params.branch } : {}),
    computedCommitment,
    expectedCommitment: params.expectedSnapshotCommitment,
    computedByteLength,
    checks: {
      commitExists,
      branchAncestor,
      treeShaMatches,
      snapshotByteLengthMatches,
      snapshotCommitmentMatches,
    },
    errors,
  };
}

/**
 * Normalizes a Git remote origin URL (HTTPS or SSH) into a canonical `host/path` or `owner/repo`
 * identifier across GitHub, GitLab (including nested subgroups), Bitbucket, Azure DevOps, and self-hosted Git.
 */
export function detectGitOriginRepository(rootDir: string): {
  scmProvider: "github" | "gitlab" | "bitbucket" | "azure_devops" | "git";
  repository: string;
} {
  try {
    const raw = runGitText(rootDir, ["remote", "get-url", "origin"]);
    return normalizeGitRepositoryUrl(raw);
  } catch {
    return { scmProvider: "git", repository: "local/repository" };
  }
}

export function normalizeGitRepositoryUrl(raw: string): {
  scmProvider: "github" | "gitlab" | "bitbucket" | "azure_devops" | "git";
  repository: string;
} {
  const cleaned = raw.trim().replace(/\.git$/i, "");

  // SSH format: git@host:path/to/repo
  const sshMatch = /^[^@]+@([^:]+):(.+)$/.exec(cleaned);
  let host = "";
  let path = "";
  if (sshMatch) {
    host = sshMatch[1]!.toLowerCase();
    path = sshMatch[2]!.replace(/^\/+|\/+$/g, "");
  } else {
    try {
      const parsed = new URL(cleaned);
      host = parsed.hostname.toLowerCase();
      path = parsed.pathname.replace(/^\/+|\/+$/g, "");
    } catch {
      return { scmProvider: "git", repository: cleaned.toLowerCase() };
    }
  }

  if (host === "github.com" || host === "www.github.com") {
    return { scmProvider: "github", repository: path.toLowerCase() };
  }
  if (host === "gitlab.com" || host === "www.gitlab.com") {
    return { scmProvider: "gitlab", repository: `gitlab.com/${path.toLowerCase()}` };
  }
  if (host === "bitbucket.org" || host === "www.bitbucket.org") {
    return { scmProvider: "bitbucket", repository: `bitbucket.org/${path.toLowerCase()}` };
  }
  if (host === "dev.azure.com" || host.endsWith(".visualstudio.com")) {
    return { scmProvider: "azure_devops", repository: `${host}/${path.toLowerCase()}` };
  }
  return { scmProvider: "git", repository: `${host}/${path.toLowerCase()}` };
}
