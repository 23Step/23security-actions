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
  "build",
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

/**
 * Strictly read-only repository snapshotter.
 * Never executes repository code, git hooks, or package scripts.
 * Automatically excludes local secret files (.env, private keys, etc.)
 * so credentials are never transmitted even to the customer's own LLM provider.
 */
export function readRepositoryReadOnly(options: SnapshotOptions): RepoSnapshot {
  const maxFileBytes = options.maxFileBytes ?? 128 * 1024;
  const maxTotalBytes = options.maxTotalBytes ?? 2 * 1024 * 1024;
  const maxFiles = options.maxFiles ?? 400;

  const entries: RepoFileEntry[] = [];
  let totalBytesAnalyzed = 0;
  let skippedSecretFiles = 0;
  let skippedBinaryOrLargeFiles = 0;

  function walk(currentDir: string): void {
    if (entries.length >= maxFiles || totalBytesAnalyzed >= maxTotalBytes) {
      return;
    }

    const dirEntries = readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    );

    for (const entry of dirEntries) {
      if (entries.length >= maxFiles || totalBytesAnalyzed >= maxTotalBytes) {
        return;
      }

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

      const ext = extname(entry.name).toLowerCase();
      const lowerName = entry.name.toLowerCase();
      if (!TEXT_EXTENSIONS.has(ext) && lowerName !== "dockerfile" && lowerName !== "makefile") {
        skippedBinaryOrLargeFiles += 1;
        continue;
      }

      const stats = statSync(fullPath);
      if (stats.size > maxFileBytes || totalBytesAnalyzed + stats.size > maxTotalBytes) {
        skippedBinaryOrLargeFiles += 1;
        continue;
      }

      const buf = readFileSync(fullPath);
      // Skip files containing NUL bytes (binary content)
      if (buf.includes(0)) {
        skippedBinaryOrLargeFiles += 1;
        continue;
      }

      const rel = relative(options.rootDir, fullPath).replace(/\\/g, "/");
      entries.push({
        relativePath: rel,
        bytes: buf.byteLength,
        content: buf.toString("utf8"),
      });
      totalBytesAnalyzed += buf.byteLength;
    }
  }

  walk(options.rootDir);

  return {
    filesAnalyzed: entries.length,
    totalBytesAnalyzed,
    skippedSecretFiles,
    skippedBinaryOrLargeFiles,
    entries,
  };
}
