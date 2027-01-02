import { createHash, randomBytes } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { RunnerCapability, TestingProfile } from "./profiles.js";
import { computeRunnerCapabilities } from "./profiles.js";
import { gitSafeDirArgs } from "./security-utils.js";

export const TEST_TRANSCRIPT_START_MARKER = "<<<23SEC_TOOL_TRANSCRIPT_START>>>";
export const TEST_TRANSCRIPT_END_MARKER = "<<<23SEC_TOOL_TRANSCRIPT_END>>>";

const MAX_TOTAL_TRANSCRIPT_BYTES = 48_000;

export interface SandboxCommandResult {
  id: string;
  tier: RunnerCapability;
  tool: string;
  command: string;
  rationale?: string;
  exitCode: number;
  durationMs: number;
  stdout: string;
  stderr: string;
  truncated: boolean;
  skipped?: boolean;
  skipReason?: string;
}

export interface SandboxSkipNotice {
  tier: RunnerCapability;
  tool: string;
  reason: string;
}

export interface LlmSandboxCommandProposal {
  label: string;
  rationale: string;
  command: string;
}

export interface LlmSandboxNodeCheckProposal {
  label: string;
  rationale: string;
  lang?: "mjs" | "ts";
  code: string;
}

export interface LlmSandboxPlan {
  commands: LlmSandboxCommandProposal[];
  nodeChecks: LlmSandboxNodeCheckProposal[];
}

export type LlmSandboxPlannerFn = (context: {
  capabilities: readonly RunnerCapability[];
  baselineResults: readonly SandboxCommandResult[];
  workDir: string;
  hasNodeModules: boolean;
}) => Promise<LlmSandboxPlan>;

export interface ToolTranscriptOpening {
  openingVersion: "23sec.transcript-opening.v1";
  commitSha: string;
  treeSha: string;
  blinderHex: string;
  toolTranscriptCommitment: string;
  transcriptByteLength: number;
  vulnDbDigest?: string;
  executions: Array<{
    id: string;
    tier: RunnerCapability;
    tool: string;
    command: string;
    exitCode: number;
    durationMs: number;
  }>;
}

export interface SanitizedSandboxMetadata {
  capabilitiesExecuted: RunnerCapability[];
  toolsExecuted: string[];
  vulnDbDigest?: string;
  toolTranscriptCommitment?: string;
  testsPassed: number;
  testsFailed: number;
}

export interface SandboxExecutionOutput {
  metadata: SanitizedSandboxMetadata;
  transcriptBody: string;
  opening?: ToolTranscriptOpening;
  results: SandboxCommandResult[];
  skippedNotices: SandboxSkipNotice[];
  dependencyHydration?: {
    hydrated: boolean;
    method?: "symlink" | "npm-ci";
    durationMs?: number;
    warning?: string;
  };
}

export interface SandboxCommandRunner {
  isToolAvailable(bin: string): boolean;
  run(params: {
    bin: string;
    args: string[];
    cwd: string;
    env: Record<string, string>;
    timeoutMs: number;
    maxOutputBytes: number;
  }): { exitCode: number; stdout: string; stderr: string; durationMs: number; truncated: boolean };
}

export interface SandboxExecutionOptions {
  repoDir: string;
  commitSha: string;
  treeSha: string;
  profiles: readonly TestingProfile[];
  enabled?: boolean;
  /** Optional explicit test command from `.23security.json` or CLI (`repo-tests` capability). Set "none" to disable auto-detection. */
  repoTestCommand?: string;
  /** Auto-detect repo test command (npm test / pytest / go test / cargo test) when repoTestCommand is omitted (default true). */
  autoDetectRepoTest?: boolean;
  /** Hydrate Node.js dependencies (symlink existing node_modules or secretless `npm ci --ignore-scripts`) before repo-tests/poc (default true when not using a custom commandRunner). */
  hydrateDeps?: boolean;
  /** Optional static configured PoC commands (`poc` capability). */
  pocCommands?: readonly string[];
  /** Optional static or LLM-proposed safe PoC scripts (`poc` capability). */
  pocNodeChecks?: readonly LlmSandboxNodeCheckProposal[];
  /** Optional offline vulnerability DB directory for Trivy/OSV digest tracking. */
  vulnDbDir?: string;
  /** Per-command timeout in ms (default 30_000). */
  timeoutMs?: number;
  /** Max captured output bytes per command (default 10_240). */
  maxOutputBytes?: number;
  /** Optional command runner override for deterministic tests. */
  commandRunner?: SandboxCommandRunner;
  /** Skip git archive materialization (use repoDir directly in unit tests when already isolated). */
  skipArchiveMaterialization?: boolean;
}

export interface AsyncSandboxExecutionOptions extends SandboxExecutionOptions {
  /** Optional Phase 1 LLM planner that inspects baseline results & snapshot to propose allowlisted PoC commands and Node/TS verification probes. */
  llmPlanner?: LlmSandboxPlannerFn;
}

const SAFE_SANDBOX_ENV_KEYS = new Set([
  "PATH",
  "LANG",
  "LC_ALL",
  "TZ",
  "TERM",
  "NO_COLOR",
  "NODE_ENV",
]);

const FORBIDDEN_SANDBOX_CMD_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "network exfiltration utility", regex: /\b(?:curl|wget|nc|ncat|netcat|ssh|scp|sftp|telnet|ftp)\b/i },
  { label: "git remote mutation", regex: /\bgit\s+(?:push|remote|fetch|pull|clone)\b/i },
  { label: "proc environ inspection", regex: /\/proc\/[^\s]*environ/i },
  { label: "shell command substitution or chaining", regex: /[;`&<>]|\$\(/ },
];

const FORBIDDEN_POC_SCRIPT_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "child_process execution", regex: /\b(?:node:)?child_process\b|\b(?:execSync|execFileSync|spawnSync|spawn|execFile|fork)\s*\(/i },
  { label: "network or socket API", regex: /(?:from|import|require\s*\()\s*["'](?:node:)?(?:net|tls|dgram|dns|http|https|http2)["']|\bimport\s*\(\s*["'](?:node:)?(?:net|tls|dgram|dns|http|https|http2)["']|\bfetch\s*\(|\bWebSocket\b|\bXMLHttpRequest\b/i },
  { label: "worker or cluster spawn", regex: /\b(?:node:)?(?:worker_threads|cluster)\b/i },
  { label: "process secret or lifecycle access", regex: /\bprocess\.(?:env|kill|binding|dlopen|chdir|umask)\b/i },
  { label: "dynamic code evaluation", regex: /\beval\s*\(|\bnew\s+Function\b/i },
  { label: "filesystem mutation", regex: /\b(?:writeFile|appendFile|rmSync|unlink|rmdir|mkdir|chmod|chown|rename|copyFile|createWriteStream|truncate)\w*\s*\(/i },
  { label: "sensitive system path", regex: /\/(?:proc|etc|root|sys|dev)\//i },
  { label: "parent directory escape", regex: /\.\.\/\.\.\// },
];

function sanitizeToolId(raw: string): string {
  const cleaned = raw.toLowerCase().replace(/[^a-z0-9:_-]/g, "").slice(0, 40);
  return cleaned || "tool";
}

/**
 * Produces a strictly secretless environment for offline sandbox execution.
 * Strips all BYOK API keys, OIDC tokens, cloud credentials, and CI secrets.
 */
export function buildSanitizedSandboxEnv(
  baseEnv: Record<string, string | undefined>,
  sandboxHome: string,
  vulnDbDir?: string,
): Record<string, string> {
  const out: Record<string, string> = {
    CI: "true",
    HOME: sandboxHome,
    TMPDIR: sandboxHome,
    NO_COLOR: "1",
    SEMGREP_SEND_METRICS: "off",
    TRIVY_OFFLINE_SCAN: "true",
    TRIVY_SKIP_DB_UPDATE: "true",
    TRIVY_SKIP_JAVA_DB_UPDATE: "true",
    DO_NOT_TRACK: "1",
    npm_config_cache: join(sandboxHome, ".npm"),
    npm_config_update_notifier: "false",
    npm_config_audit: "false",
    npm_config_fund: "false",
  };
  if (vulnDbDir && existsSync(vulnDbDir)) {
    out.TRIVY_CACHE_DIR = vulnDbDir;
  }
  for (const key of SAFE_SANDBOX_ENV_KEYS) {
    const val = baseEnv[key];
    if (typeof val === "string" && val.length > 0) {
      out[key] = val;
    }
  }
  if (!out.PATH) {
    out.PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
  }
  return out;
}

/**
 * Validates that a user- or LLM-proposed sandbox command does not attempt network
 * exfiltration, shell chaining, or credential inspection.
 */
export function parseSafeSandboxCommand(rawCommand: string): { bin: string; args: string[] } {
  const trimmed = rawCommand.trim();
  if (!trimmed || trimmed.length > 400) {
    throw new Error("Sandbox command must be a non-empty command under 400 characters.");
  }
  for (const rule of FORBIDDEN_SANDBOX_CMD_PATTERNS) {
    if (rule.regex.test(trimmed)) {
      throw new Error(`Sandbox security violation: blocked ${rule.label} in command "${trimmed}".`);
    }
  }
  const tokens = trimmed.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) ?? [];
  if (tokens.length === 0) {
    throw new Error("Unable to parse sandbox command.");
  }
  const rawBin = tokens[0]!.replace(/^["']|["']$/g, "");
  // Disallow pipes anywhere outside quoted regex args for `rg`
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i]!;
    const isQuoted = (tok.startsWith('"') && tok.endsWith('"')) || (tok.startsWith("'") && tok.endsWith("'"));
    if (tok.includes("|") && !(rawBin === "rg" && isQuoted && i > 0)) {
      throw new Error(`Sandbox security violation: blocked shell pipe in command "${trimmed}".`);
    }
  }
  const cleaned = tokens.map((t) =>
    (t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))
      ? t.slice(1, -1)
      : t,
  );
  const [bin, ...args] = cleaned;
  const ALLOWED_BINS = new Set([
    "npm",
    "npx",
    "pnpm",
    "yarn",
    "node",
    "tsx",
    "vitest",
    "jest",
    "pytest",
    "python",
    "python3",
    "go",
    "cargo",
    "rustc",
    "mvn",
    "gradle",
    "dotnet",
    "bundle",
    "rspec",
    "php",
    "phpunit",
    "semgrep",
    "trivy",
    "osv-scanner",
    "gitleaks",
    "checkov",
    "rg",
  ]);
  if (!bin || !ALLOWED_BINS.has(bin)) {
    throw new Error(
      `Sandbox security violation: executable "${bin ?? ""}" is not in the allowlisted offline test/scanner binaries.`,
    );
  }
  // Force inline JS/Python eval payloads through `validateSafePocScript` (`nodeChecks`) rather than raw CLI `-e`/`-c`
  if ((bin === "node" || bin === "tsx") && args.some((a) => a === "-e" || a === "--eval" || a === "-p" || a === "--print")) {
    throw new Error(
      `Sandbox security violation: inline "${bin} -e/--eval" commands must be submitted via validated nodeChecks.`,
    );
  }
  if ((bin === "python" || bin === "python3") && args.some((a) => a === "-c")) {
    throw new Error(
      `Sandbox security violation: inline "${bin} -c" execution is disallowed in sandbox commands.`,
    );
  }
  if (bin === "npm" && args[0] && ["publish", "login", "adduser", "token", "owner", "org", "access"].includes(args[0])) {
    throw new Error(`Sandbox security violation: blocked npm subcommand "${args[0]}".`);
  }
  return { bin, args };
}

/**
 * Validates that an LLM-proposed PoC/security assertion script is read-only,
 * offline, and free of process/env/network/filesystem mutation primitives.
 */
export function validateSafePocScript(code: string): void {
  const trimmed = code.trim();
  if (trimmed.length < 10 || trimmed.length > 3500) {
    throw new Error("PoC script must be between 10 and 3500 characters.");
  }
  for (const rule of FORBIDDEN_POC_SCRIPT_PATTERNS) {
    if (rule.regex.test(trimmed)) {
      throw new Error(`Sandbox PoC script security violation: blocked ${rule.label}.`);
    }
  }
}

export function detectDefaultRepoTestCommand(
  workDir: string,
  runner: SandboxCommandRunner,
): string | undefined {
  const pkgPath = join(workDir, "package.json");
  if (existsSync(pkgPath) && runner.isToolAvailable("npm")) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as {
        scripts?: Record<string, unknown>;
      };
      const testScript = typeof pkg.scripts?.test === "string" ? pkg.scripts.test.trim() : "";
      if (testScript && !/no test specified/i.test(testScript)) {
        return "npm test";
      }
    } catch {
      // Ignore invalid package.json
    }
  }
  if (
    (existsSync(join(workDir, "pyproject.toml")) || existsSync(join(workDir, "pytest.ini"))) &&
    runner.isToolAvailable("pytest")
  ) {
    return "pytest";
  }
  if (existsSync(join(workDir, "go.mod")) && runner.isToolAvailable("go")) {
    return "go test ./...";
  }
  if (existsSync(join(workDir, "Cargo.toml")) && runner.isToolAvailable("cargo")) {
    return "cargo test";
  }
  return undefined;
}

function hydrateNodeDependenciesIfNeeded(params: {
  repoDir: string;
  workDir: string;
  sandboxEnv: Record<string, string>;
  runner: SandboxCommandRunner;
}): {
  hydrated: boolean;
  method?: "symlink" | "npm-ci";
  durationMs?: number;
  warning?: string;
} {
  const { repoDir, workDir, sandboxEnv, runner } = params;
  if (!existsSync(join(workDir, "package.json"))) {
    return { hydrated: false };
  }
  const targetNodeModules = join(workDir, "node_modules");
  if (existsSync(targetNodeModules)) {
    return { hydrated: true };
  }

  // Prefer zero-network symlink if the checkout already has node_modules installed
  const sourceNodeModules = join(repoDir, "node_modules");
  if (repoDir !== workDir && existsSync(sourceNodeModules)) {
    try {
      symlinkSync(sourceNodeModules, targetNodeModules, "dir");
      return { hydrated: true, method: "symlink", durationMs: 0 };
    } catch {
      // Fall through to npm ci
    }
  }

  if (existsSync(join(workDir, "package-lock.json")) && runner.isToolAvailable("npm")) {
    const res = runner.run({
      bin: "npm",
      args: ["ci", "--ignore-scripts", "--no-audit", "--no-fund", "--prefer-offline"],
      cwd: workDir,
      env: sandboxEnv,
      timeoutMs: 120_000,
      maxOutputBytes: 4_096,
    });
    if (res.exitCode === 0 && existsSync(targetNodeModules)) {
      return { hydrated: true, method: "npm-ci", durationMs: res.durationMs };
    }
    const detail = (res.stderr || res.stdout).trim().split(/\r?\n/).slice(-3).join(" ").slice(0, 220);
    return {
      hydrated: false,
      method: "npm-ci",
      durationMs: res.durationMs,
      warning: `Secretless npm ci --ignore-scripts exited ${res.exitCode}${detail ? `: ${detail}` : ""}`,
    };
  }

  return { hydrated: false, warning: "No package-lock.json found for Node dependency hydration" };
}

export function computeDirectoryDigest(dirPath: string): string | undefined {
  if (!dirPath || !existsSync(dirPath)) return undefined;
  const hash = createHash("sha256");
  let fileCount = 0;
  const walk = (current: string, prefix: string): void => {
    const entries = readdirSync(current).sort();
    for (const name of entries) {
      const full = join(current, name);
      const rel = prefix ? `${prefix}/${name}` : name;
      const st = statSync(full);
      if (st.isDirectory()) {
        walk(full, rel);
      } else if (st.isFile()) {
        fileCount += 1;
        hash.update(rel, "utf8");
        hash.update("\0");
        hash.update(readFileSync(full));
        hash.update("\0");
      }
    }
  };
  walk(dirPath, "");
  if (fileCount === 0) return undefined;
  return `sha256:${hash.digest("hex")}`;
}

export const defaultSandboxCommandRunner: SandboxCommandRunner = {
  isToolAvailable(bin: string): boolean {
    if (bin.includes("/")) {
      return existsSync(bin);
    }
    const probe = spawnSync("which", [bin], { encoding: "utf8", timeout: 3000 });
    return probe.status === 0 && Boolean(probe.stdout?.trim());
  },
  run({ bin, args, cwd, env, timeoutMs, maxOutputBytes }) {
    const started = Date.now();
    const res = spawnSync(bin, args, {
      cwd,
      env,
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: Math.max(maxOutputBytes * 4, 2 * 1024 * 1024),
    });
    const durationMs = Date.now() - started;
    const rawOut = res.stdout ?? "";
    const rawErr = res.stderr ?? "";
    const truncated = rawOut.length > maxOutputBytes || rawErr.length > maxOutputBytes;
    return {
      exitCode: typeof res.status === "number" ? res.status : 1,
      stdout: rawOut.slice(0, maxOutputBytes),
      stderr: rawErr.slice(0, maxOutputBytes),
      durationMs,
      truncated,
    };
  },
};

function materializeGitTreeIntoTempDir(repoDir: string, treeSha: string): string {
  const sandboxRoot = mkdtempSync(join(tmpdir(), "23sec-sandbox-"));
  const archive = execFileSync("git", [...gitSafeDirArgs(repoDir), "-C", repoDir, "archive", "--format=tar", treeSha], {
    maxBuffer: 256 * 1024 * 1024,
  });
  execFileSync("tar", ["-xf", "-", "-C", sandboxRoot], {
    input: archive,
    maxBuffer: 32 * 1024 * 1024,
  });
  return sandboxRoot;
}

export function buildToolTranscriptCommitment(params: {
  commitSha: string;
  treeSha: string;
  results: readonly SandboxCommandResult[];
  vulnDbDigest?: string;
  blinderHex?: string;
}): { transcriptBody: string; opening: ToolTranscriptOpening } {
  const rawBody = params.results
    .map((r) =>
      [
        `--- TOOL [${r.tier}] ${r.tool}: ${r.command} (exit=${r.exitCode}, ${r.durationMs}ms) ---`,
        ...(r.rationale ? [`RATIONALE: ${r.rationale}`] : []),
        r.stdout.trim() ? `STDOUT:\n${r.stdout.trim()}` : "STDOUT: (empty)",
        r.stderr.trim() ? `STDERR:\n${r.stderr.trim()}` : "",
      ]
        .filter(Boolean)
        .join("\n"),
    )
    .join("\n\n");

  const transcriptBody =
    Buffer.byteLength(rawBody, "utf8") > MAX_TOTAL_TRANSCRIPT_BYTES
      ? `${rawBody.slice(0, MAX_TOTAL_TRANSCRIPT_BYTES - 64)}\n... [transcript truncated to ${MAX_TOTAL_TRANSCRIPT_BYTES} bytes]`
      : rawBody;

  const blinderHex = params.blinderHex ?? randomBytes(32).toString("hex");
  const payloadBytes = Buffer.from(transcriptBody, "utf8");
  const blinderBytes = Buffer.from(blinderHex, "hex");
  const commitment = `sha256:${createHash("sha256")
    .update(payloadBytes)
    .update(blinderBytes)
    .digest("hex")}`;

  return {
    transcriptBody,
    opening: {
      openingVersion: "23sec.transcript-opening.v1",
      commitSha: params.commitSha,
      treeSha: params.treeSha,
      blinderHex,
      toolTranscriptCommitment: commitment,
      transcriptByteLength: payloadBytes.byteLength,
      ...(params.vulnDbDigest ? { vulnDbDigest: params.vulnDbDigest } : {}),
      executions: params.results.map((r) => ({
        id: r.id,
        tier: r.tier,
        tool: r.tool,
        command: r.command,
        exitCode: r.exitCode,
        durationMs: r.durationMs,
      })),
    },
  };
}

export function verifyToolTranscriptOpening(params: {
  transcriptBody: string;
  opening: ToolTranscriptOpening;
}): boolean {
  const payloadBytes = Buffer.from(params.transcriptBody, "utf8");
  const blinderBytes = Buffer.from(params.opening.blinderHex, "hex");
  const computed = `sha256:${createHash("sha256")
    .update(payloadBytes)
    .update(blinderBytes)
    .digest("hex")}`;
  return (
    computed === params.opening.toolTranscriptCommitment &&
    payloadBytes.byteLength === params.opening.transcriptByteLength
  );
}

interface SandboxRunContext {
  capabilities: readonly RunnerCapability[];
  runner: SandboxCommandRunner;
  isCustomRunner: boolean;
  workDir: string;
  sandboxEnv: Record<string, string>;
  timeoutMs: number;
  maxOutputBytes: number;
  vulnDbDir?: string;
  results: SandboxCommandResult[];
  skippedNotices: SandboxSkipNotice[];
  capabilitiesExecuted: Set<RunnerCapability>;
  toolsExecuted: Set<string>;
  testsPassed: number;
  testsFailed: number;
}

function executeTier1Scanners(ctx: SandboxRunContext): void {
  if (!ctx.capabilities.includes("scan")) return;
  const hasTrivyDb = Boolean(ctx.vulnDbDir && existsSync(join(ctx.vulnDbDir, "db", "trivy.db")));
  const trivyArgs = hasTrivyDb && ctx.vulnDbDir
    ? [
        "fs",
        "--offline-scan",
        "--skip-db-update",
        "--cache-dir",
        ctx.vulnDbDir,
        "--scanners",
        "vuln,misconfig,secret",
        "--severity",
        "MEDIUM,HIGH,CRITICAL",
        "--format",
        "table",
        "--quiet",
        ".",
      ]
    : [
        "fs",
        "--offline-scan",
        "--scanners",
        "misconfig,secret",
        "--severity",
        "MEDIUM,HIGH,CRITICAL",
        "--format",
        "table",
        "--quiet",
        ".",
      ];

  const scanSpecs: Array<{ tool: string; bin: string; args: string[] }> = [
    {
      tool: "gitleaks",
      bin: "gitleaks",
      args: ["detect", "--no-git", "--redact", "--no-banner", "--source", ".", "--exit-code", "0"],
    },
    {
      tool: "trivy",
      bin: "trivy",
      args: trivyArgs,
    },
    {
      tool: "osv-scanner",
      bin: "osv-scanner",
      args: ["scan", "--offline", "--format", "json", "."],
    },
    {
      tool: "semgrep",
      bin: "semgrep",
      args: ["scan", "--metrics=off", "--json", "--quiet", "."],
    },
  ];

  for (const spec of scanSpecs) {
    if (!ctx.runner.isToolAvailable(spec.bin)) {
      ctx.skippedNotices.push({
        tier: "scan",
        tool: spec.tool,
        reason: `Binary "${spec.bin}" not installed in runner environment`,
      });
      continue;
    }
    ctx.capabilitiesExecuted.add("scan");
    ctx.toolsExecuted.add(sanitizeToolId(spec.tool));
    const execRes = ctx.runner.run({
      bin: spec.bin,
      args: spec.args,
      cwd: ctx.workDir,
      env: ctx.sandboxEnv,
      timeoutMs: Math.max(ctx.timeoutMs, 60_000),
      maxOutputBytes: ctx.maxOutputBytes,
    });
    ctx.results.push({
      id: `scan-${spec.tool}`,
      tier: "scan",
      tool: sanitizeToolId(spec.tool),
      command: `${spec.bin} ${spec.args.join(" ")}`,
      ...execRes,
    });
  }
}

function executeTier3RepoTests(
  ctx: SandboxRunContext,
  options: SandboxExecutionOptions,
): void {
  if (!ctx.capabilities.includes("repo-tests")) return;
  const explicit = options.repoTestCommand?.trim();
  if (explicit && explicit.toLowerCase() === "none") {
    ctx.skippedNotices.push({
      tier: "repo-tests",
      tool: "repo-tests",
      reason: 'Explicitly disabled via repo_test_command="none"',
    });
    return;
  }

  const effectiveCommand =
    explicit ||
    (options.autoDetectRepoTest !== false ? detectDefaultRepoTestCommand(ctx.workDir, ctx.runner) : undefined);

  if (!effectiveCommand) {
    ctx.skippedNotices.push({
      tier: "repo-tests",
      tool: "repo-tests",
      reason: "No repo_test_command configured and no supported test suite auto-detected",
    });
    return;
  }

  let parsed: { bin: string; args: string[] };
  try {
    parsed = parseSafeSandboxCommand(effectiveCommand);
  } catch (err) {
    ctx.skippedNotices.push({
      tier: "repo-tests",
      tool: "repo-tests",
      reason: err instanceof Error ? err.message : "Rejected unsafe test command",
    });
    return;
  }

  if (!ctx.runner.isToolAvailable(parsed.bin)) {
    ctx.skippedNotices.push({
      tier: "repo-tests",
      tool: `test:${parsed.bin}`,
      reason: `Executable "${parsed.bin}" is not available in runner`,
    });
    return;
  }

  ctx.capabilitiesExecuted.add("repo-tests");
  const toolId = sanitizeToolId(`test:${parsed.bin}`);
  ctx.toolsExecuted.add(toolId);
  const execRes = ctx.runner.run({
    bin: parsed.bin,
    args: parsed.args,
    cwd: ctx.workDir,
    env: ctx.sandboxEnv,
    timeoutMs: Math.max(ctx.timeoutMs, 120_000),
    maxOutputBytes: ctx.maxOutputBytes,
  });
  if (execRes.exitCode === 0) ctx.testsPassed += 1;
  else ctx.testsFailed += 1;
  ctx.results.push({
    id: "repo-tests-1",
    tier: "repo-tests",
    tool: toolId,
    command: effectiveCommand,
    rationale: explicit ? "Configured repository test suite" : "Auto-detected repository test suite",
    ...execRes,
  });
}

function executePocCommands(
  ctx: SandboxRunContext,
  commands: ReadonlyArray<{ command: string; rationale?: string; prefix?: string }>,
): void {
  if (!ctx.capabilities.includes("poc") || commands.length === 0) return;
  let idx = ctx.results.filter((r) => r.tier === "poc").length;
  for (const item of commands) {
    let parsed: { bin: string; args: string[] };
    try {
      parsed = parseSafeSandboxCommand(item.command);
    } catch (err) {
      ctx.skippedNotices.push({
        tier: "poc",
        tool: item.prefix ?? "poc",
        reason: err instanceof Error ? err.message : "Blocked unsafe PoC command",
      });
      continue;
    }
    if (!ctx.runner.isToolAvailable(parsed.bin)) {
      ctx.skippedNotices.push({
        tier: "poc",
        tool: `poc:${parsed.bin}`,
        reason: `Binary "${parsed.bin}" not installed`,
      });
      continue;
    }
    idx += 1;
    ctx.capabilitiesExecuted.add("poc");
    const toolId = sanitizeToolId(`${item.prefix ?? "poc:"}${parsed.bin}`);
    ctx.toolsExecuted.add(toolId);
    const execRes = ctx.runner.run({
      bin: parsed.bin,
      args: parsed.args,
      cwd: ctx.workDir,
      env: ctx.sandboxEnv,
      timeoutMs: ctx.timeoutMs,
      maxOutputBytes: ctx.maxOutputBytes,
    });
    // For `rg`, exit 0 (matches) and exit 1 (0 matches found) are both normal non-error completions
    const ok = parsed.bin === "rg" ? execRes.exitCode === 0 || execRes.exitCode === 1 : execRes.exitCode === 0;
    if (ok) ctx.testsPassed += 1;
    else ctx.testsFailed += 1;
    ctx.results.push({
      id: `poc-${idx}`,
      tier: "poc",
      tool: toolId,
      command: item.command.trim(),
      ...(item.rationale ? { rationale: item.rationale } : {}),
      ...execRes,
    });
  }
}

function executePocNodeChecks(
  ctx: SandboxRunContext,
  checks: readonly LlmSandboxNodeCheckProposal[],
): void {
  if (!ctx.capabilities.includes("poc") || checks.length === 0) return;
  let idx = ctx.results.filter((r) => r.tier === "poc").length;
  for (const check of checks.slice(0, 3)) {
    try {
      validateSafePocScript(check.code);
    } catch (err) {
      ctx.skippedNotices.push({
        tier: "poc",
        tool: "poc:llm-script",
        reason: `${check.label}: ${err instanceof Error ? err.message : "Rejected unsafe script"}`,
      });
      continue;
    }

    const isTs = check.lang === "ts";
    const ext = isTs ? "ts" : "mjs";
    const scriptName = `.23sec-poc-${idx + 1}.${ext}`;
    const scriptPath = join(ctx.workDir, scriptName);

    let bin = "node";
    let args: string[] = ["--disallow-code-generation-from-strings", scriptName];
    if (isTs) {
      const localTsx = join(ctx.workDir, "node_modules", ".bin", "tsx");
      if (existsSync(localTsx)) {
        bin = localTsx;
        args = [scriptName];
      } else if (ctx.runner.isToolAvailable("tsx")) {
        bin = "tsx";
        args = [scriptName];
      } else {
        bin = "node";
        args = ["--experimental-strip-types", scriptName];
      }
    }

    if (!ctx.runner.isToolAvailable(bin)) {
      ctx.skippedNotices.push({
        tier: "poc",
        tool: "poc:llm-script",
        reason: `${check.label}: runtime "${bin}" unavailable`,
      });
      continue;
    }

    idx += 1;
    writeFileSync(scriptPath, check.code, "utf8");
    try {
      ctx.capabilitiesExecuted.add("poc");
      const toolId = sanitizeToolId("poc:llm-script");
      ctx.toolsExecuted.add(toolId);
      const execRes = ctx.runner.run({
        bin,
        args,
        cwd: ctx.workDir,
        env: ctx.sandboxEnv,
        timeoutMs: Math.min(ctx.timeoutMs, 20_000),
        maxOutputBytes: Math.min(ctx.maxOutputBytes, 8_192),
      });
      if (execRes.exitCode === 0) ctx.testsPassed += 1;
      else ctx.testsFailed += 1;
      ctx.results.push({
        id: `poc-script-${idx}`,
        tier: "poc",
        tool: toolId,
        command: `${isTs ? "tsx" : "node"} ${scriptName} (${check.label})`,
        rationale: check.rationale,
        ...execRes,
      });
    } finally {
      try {
        unlinkSync(scriptPath);
      } catch {
        // Ignore cleanup errors
      }
    }
  }
}

function finalizeSandboxOutput(
  ctx: SandboxRunContext,
  options: SandboxExecutionOptions,
  vulnDbDigest: string | undefined,
  dependencyHydration: SandboxExecutionOutput["dependencyHydration"],
): SandboxExecutionOutput {
  if (ctx.results.length === 0) {
    return {
      metadata: {
        capabilitiesExecuted: Array.from(ctx.capabilitiesExecuted),
        toolsExecuted: Array.from(ctx.toolsExecuted).slice(0, 20),
        ...(vulnDbDigest ? { vulnDbDigest } : {}),
        testsPassed: ctx.testsPassed,
        testsFailed: ctx.testsFailed,
      },
      transcriptBody: "",
      results: ctx.results,
      skippedNotices: ctx.skippedNotices,
      ...(dependencyHydration ? { dependencyHydration } : {}),
    };
  }

  const { transcriptBody, opening } = buildToolTranscriptCommitment({
    commitSha: options.commitSha,
    treeSha: options.treeSha,
    results: ctx.results,
    vulnDbDigest,
  });

  return {
    metadata: {
      capabilitiesExecuted: Array.from(ctx.capabilitiesExecuted),
      toolsExecuted: Array.from(ctx.toolsExecuted).slice(0, 20),
      ...(vulnDbDigest ? { vulnDbDigest } : {}),
      toolTranscriptCommitment: opening.toolTranscriptCommitment,
      testsPassed: ctx.testsPassed,
      testsFailed: ctx.testsFailed,
    },
    transcriptBody,
    opening,
    results: ctx.results,
    skippedNotices: ctx.skippedNotices,
    ...(dependencyHydration ? { dependencyHydration } : {}),
  };
}

/**
 * Executes profile-scoped offline scanners (`scan`), static PoC tests (`poc`), and
 * repo test suites (`repo-tests`) against an immutable `treeSha` in a secretless sandbox.
 */
export function runIsolatedSandboxChecks(options: SandboxExecutionOptions): SandboxExecutionOutput {
  const capabilities = computeRunnerCapabilities(options.profiles);
  if (options.enabled === false || capabilities.length === 0) {
    return {
      metadata: {
        capabilitiesExecuted: [],
        toolsExecuted: [],
        testsPassed: 0,
        testsFailed: 0,
      },
      transcriptBody: "",
      results: [],
      skippedNotices: [],
    };
  }

  const isCustomRunner = Boolean(options.commandRunner);
  const runner = options.commandRunner ?? defaultSandboxCommandRunner;
  const timeoutMs = options.timeoutMs ?? 30_000;
  const maxOutputBytes = options.maxOutputBytes ?? 10_240;
  const vulnDbDigest = options.vulnDbDir ? computeDirectoryDigest(options.vulnDbDir) : undefined;

  let tempDir: string | undefined;
  let workDir = options.repoDir;
  if (!options.skipArchiveMaterialization) {
    tempDir = materializeGitTreeIntoTempDir(options.repoDir, options.treeSha);
    workDir = tempDir;
  }

  const sandboxHome = mkdtempSync(join(tmpdir(), "23sec-sandbox-home-"));
  const sandboxEnv = buildSanitizedSandboxEnv(process.env, sandboxHome, options.vulnDbDir);
  const ctx: SandboxRunContext = {
    capabilities,
    runner,
    isCustomRunner,
    workDir,
    sandboxEnv,
    timeoutMs,
    maxOutputBytes,
    vulnDbDir: options.vulnDbDir,
    results: [],
    skippedNotices: [],
    capabilitiesExecuted: new Set<RunnerCapability>(),
    toolsExecuted: new Set<string>(),
    testsPassed: 0,
    testsFailed: 0,
  };

  let dependencyHydration: SandboxExecutionOutput["dependencyHydration"];
  try {
    // Tier 1 FIRST (clean git archive before node_modules hydration)
    executeTier1Scanners(ctx);

    // Optional secretless dependency hydration for Tier 3 (`repo-tests`) and Tier 2 (`poc`)
    const shouldHydrate =
      options.hydrateDeps !== undefined ? options.hydrateDeps : !isCustomRunner;
    if (shouldHydrate && (capabilities.includes("repo-tests") || capabilities.includes("poc"))) {
      dependencyHydration = hydrateNodeDependenciesIfNeeded({
        repoDir: options.repoDir,
        workDir,
        sandboxEnv,
        runner,
      });
    }

    // Tier 2: Static configured PoC commands & scripts
    if (options.pocCommands && options.pocCommands.length > 0) {
      executePocCommands(
        ctx,
        options.pocCommands.map((c) => ({ command: c, prefix: "poc:" })),
      );
    }
    if (options.pocNodeChecks && options.pocNodeChecks.length > 0) {
      executePocNodeChecks(ctx, options.pocNodeChecks);
    }

    // Tier 3: Repo test suite / quality gate (`repo-tests`)
    executeTier3RepoTests(ctx, options);
  } finally {
    if (tempDir) {
      rmSync(tempDir, { recursive: true, force: true });
    }
    rmSync(sandboxHome, { recursive: true, force: true });
  }

  return finalizeSandboxOutput(ctx, options, vulnDbDigest, dependencyHydration);
}

/**
 * Full 2-phase sandbox runner used by `23sec-runner attest`:
 * 1. Runs Tier 1 offline scanners on clean `treeSha`, hydrates Node deps secretlessly,
 *    runs Tier 3 repo tests + static Tier 2 PoCs.
 * 2. Invokes the optional Phase 1 LLM planner to propose targeted read-only verification
 *    commands & Node/TS security probe scripts, validates them against strict safety rules,
 *    and executes them inside the same isolated secretless sandbox.
 * 3. Commits the unified transcript via `toolTranscriptCommitment` before Phase 2 zkTLS scoring.
 */
export async function runIsolatedSandboxChecksAsync(
  options: AsyncSandboxExecutionOptions,
): Promise<SandboxExecutionOutput> {
  const capabilities = computeRunnerCapabilities(options.profiles);
  if (options.enabled === false || capabilities.length === 0) {
    return {
      metadata: {
        capabilitiesExecuted: [],
        toolsExecuted: [],
        testsPassed: 0,
        testsFailed: 0,
      },
      transcriptBody: "",
      results: [],
      skippedNotices: [],
    };
  }

  const isCustomRunner = Boolean(options.commandRunner);
  const runner = options.commandRunner ?? defaultSandboxCommandRunner;
  const timeoutMs = options.timeoutMs ?? 30_000;
  const maxOutputBytes = options.maxOutputBytes ?? 10_240;
  const vulnDbDigest = options.vulnDbDir ? computeDirectoryDigest(options.vulnDbDir) : undefined;

  let tempDir: string | undefined;
  let workDir = options.repoDir;
  if (!options.skipArchiveMaterialization) {
    tempDir = materializeGitTreeIntoTempDir(options.repoDir, options.treeSha);
    workDir = tempDir;
  }

  const sandboxHome = mkdtempSync(join(tmpdir(), "23sec-sandbox-home-"));
  const sandboxEnv = buildSanitizedSandboxEnv(process.env, sandboxHome, options.vulnDbDir);
  const ctx: SandboxRunContext = {
    capabilities,
    runner,
    isCustomRunner,
    workDir,
    sandboxEnv,
    timeoutMs,
    maxOutputBytes,
    vulnDbDir: options.vulnDbDir,
    results: [],
    skippedNotices: [],
    capabilitiesExecuted: new Set<RunnerCapability>(),
    toolsExecuted: new Set<string>(),
    testsPassed: 0,
    testsFailed: 0,
  };

  let dependencyHydration: SandboxExecutionOutput["dependencyHydration"];
  try {
    // Phase 1A: Tier 1 offline scanners on untouched git archive
    executeTier1Scanners(ctx);

    // Hydrate dependencies once for Tier 3 repo tests & Tier 2 PoC probes
    const shouldHydrate =
      options.hydrateDeps !== undefined ? options.hydrateDeps : !isCustomRunner;
    if (shouldHydrate && (capabilities.includes("repo-tests") || capabilities.includes("poc"))) {
      dependencyHydration = hydrateNodeDependenciesIfNeeded({
        repoDir: options.repoDir,
        workDir,
        sandboxEnv,
        runner,
      });
    }

    // Phase 1B: Tier 3 repo test suite
    executeTier3RepoTests(ctx, options);

    // Phase 1C: Static PoC commands/scripts from `.23security.json`
    if (options.pocCommands && options.pocCommands.length > 0) {
      executePocCommands(
        ctx,
        options.pocCommands.map((c) => ({ command: c, prefix: "poc:" })),
      );
    }
    if (options.pocNodeChecks && options.pocNodeChecks.length > 0) {
      executePocNodeChecks(ctx, options.pocNodeChecks);
    }

    // Phase 1D: LLM-driven dynamic security test & PoC execution inside the same secretless sandbox
    if (capabilities.includes("poc") && options.llmPlanner) {
      try {
        const plan = await options.llmPlanner({
          capabilities,
          baselineResults: [...ctx.results],
          workDir,
          hasNodeModules: existsSync(join(workDir, "node_modules")),
        });
        const proposedCommands = (plan.commands ?? []).slice(0, 4).map((c) => ({
          command: c.command,
          rationale: `${c.label}: ${c.rationale}`.slice(0, 200),
          prefix: "poc:llm-",
        }));
        executePocCommands(ctx, proposedCommands);
        if (plan.nodeChecks && plan.nodeChecks.length > 0) {
          executePocNodeChecks(ctx, plan.nodeChecks.slice(0, 2));
        }
      } catch (err) {
        ctx.skippedNotices.push({
          tier: "poc",
          tool: "poc:llm-planner",
          reason: `LLM PoC planning fallback: ${err instanceof Error ? err.message : String(err)}`.slice(0, 220),
        });
      }
    }
  } finally {
    if (tempDir) {
      rmSync(tempDir, { recursive: true, force: true });
    }
    rmSync(sandboxHome, { recursive: true, force: true });
  }

  return finalizeSandboxOutput(ctx, options, vulnDbDigest, dependencyHydration);
}
