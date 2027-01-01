import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative } from "node:path";

export interface RepoFileEntry {
  relativePath: string;
  bytes: number;
  content: string;
}

export interface RepoSnapshot {
  filesAnalyzed: number;
  totalBytesAnalyzed: number;
  skippedSecretFiles: number;
  skippedBinaryOrLargeFiles: number;
  entries: RepoFileEntry[];
}

const IGNORED_DIRS = new Set([
  ".git",
  ".23security-runner",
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

export interface SnapshotOptions {
  rootDir: string;
  maxFileBytes?: number;
  maxTotalBytes?: number;
  maxFiles?: number;
}

interface CandidateFile {
  fullPath: string;
  relativePath: string;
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

function roundRobinByDirectoryGroup(items: readonly CandidateFile[]): CandidateFile[] {
  const groups = new Map<string, CandidateFile[]>();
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

  const ordered: CandidateFile[] = [];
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

/**
 * Strictly read-only repository snapshotter.
 * Never executes repository code, git hooks, or package scripts.
 * Automatically excludes local secret files (.env, private keys, etc.), lockfiles,
 * and build outputs so credentials are never transmitted even to the customer's own LLM provider
 * and large monorepos fit comfortably inside frontier context windows with headroom for deep reasoning.
 */
export function readRepositoryReadOnly(options: SnapshotOptions): RepoSnapshot {
  const maxFileBytes = options.maxFileBytes ?? 96 * 1024;
  const maxTotalBytes = options.maxTotalBytes ?? 900 * 1024;
  const maxFiles = options.maxFiles ?? 400;

  const entries: RepoFileEntry[] = [];
  const tiers: [CandidateFile[], CandidateFile[], CandidateFile[]] = [[], [], []];
  let totalBytesAnalyzed = 0;
  let skippedSecretFiles = 0;
  let skippedBinaryOrLargeFiles = 0;

  function walk(currentDir: string): void {
    const dirEntries = readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    );

    for (const entry of dirEntries) {
      const fullPath = join(currentDir, entry.name);
      if (entry.isSymbolicLink()) {
        // Never follow symlinks outside the repository root
        skippedBinaryOrLargeFiles += 1;
        continue;
      }

      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) {
          continue;
        }
        walk(fullPath);
        continue;
      }

      if (!entry.isFile()) {
        continue;
      }

      if (SECRET_FILE_PATTERNS.some((re) => re.test(entry.name))) {
        skippedSecretFiles += 1;
        continue;
      }

      const lowerName = entry.name.toLowerCase();
      if (
        SKIPPED_FILENAMES.has(lowerName) ||
        lowerName.endsWith(".min.js") ||
        lowerName.endsWith(".min.css") ||
        lowerName.includes(".generated.")
      ) {
        skippedBinaryOrLargeFiles += 1;
        continue;
      }

      const ext = extname(entry.name).toLowerCase();
      if (!TEXT_EXTENSIONS.has(ext) && lowerName !== "dockerfile" && lowerName !== "makefile") {
        skippedBinaryOrLargeFiles += 1;
        continue;
      }

      const stats = statSync(fullPath);
      if (stats.size > maxFileBytes) {
        skippedBinaryOrLargeFiles += 1;
        continue;
      }

      const rel = relative(options.rootDir, fullPath).replace(/\\/g, "/");
      const dirSegs = rel.split("/").slice(0, -1);
      const group = dirSegs.slice(0, 2).join("/") || ".";
      const tier = classifyCandidateTier(rel, lowerName, ext);

      tiers[tier].push({
        fullPath,
        relativePath: rel,
        bytes: stats.size,
        tier,
        group,
      });
    }
  }

  walk(options.rootDir);

  const orderedCandidates = [
    ...roundRobinByDirectoryGroup(tiers[0]),
    ...roundRobinByDirectoryGroup(tiers[1]),
    ...roundRobinByDirectoryGroup(tiers[2]),
  ];

  for (const candidate of orderedCandidates) {
    if (entries.length >= maxFiles) {
      skippedBinaryOrLargeFiles += 1;
      continue;
    }
    if (totalBytesAnalyzed + candidate.bytes > maxTotalBytes) {
      skippedBinaryOrLargeFiles += 1;
      continue;
    }

    const buf = readFileSync(candidate.fullPath);
    // Skip files containing NUL bytes (binary content)
    if (buf.includes(0)) {
      skippedBinaryOrLargeFiles += 1;
      continue;
    }

    entries.push({
      relativePath: candidate.relativePath,
      bytes: buf.byteLength,
      content: buf.toString("utf8"),
    });
    totalBytesAnalyzed += buf.byteLength;
  }

  return {
    filesAnalyzed: entries.length,
    totalBytesAnalyzed,
    skippedSecretFiles,
    skippedBinaryOrLargeFiles,
    entries,
  };
}
