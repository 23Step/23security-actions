import { createHash, randomBytes } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { RunnerCapability, TestingProfile } from "./profiles.js";
import { computeRunnerCapabilities } from "./profiles.js";

export const TEST_TRANSCRIPT_START_MARKER = "<<<23SEC_TOOL_TRANSCRIPT_START>>>";
export const TEST_TRANSCRIPT_END_MARKER = "<<<23SEC_TOOL_TRANSCRIPT_END>>>";

export interface SandboxCommandResult {
  id: string;
  tier: RunnerCapability;
  tool: string;
  command: string;
  exitCode: number;
  durationMs: number;
  stdout: string;
  stderr: string;
  truncated: boolean;
  skipped?: boolean;
  skipReason?: string;
}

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
  /** Optional explicit test command from `.23security.json` or CLI (`repo-tests` capability). */
  repoTestCommand?: string;
  /** Optional LLM-generated or configured PoC commands (`poc` capability). */
  pocCommands?: readonly string[];
  /** Optional offline vulnerability DB directory for Trivy/OSV digest tracking. */
  vulnDbDir?: string;
  /** Per-command timeout in ms (default 30_000). */
  timeoutMs?: number;
  /** Max captured output bytes per command (default 32_768). */
  maxOutputBytes?: number;
  /** Optional command runner override for deterministic tests. */
  commandRunner?: SandboxCommandRunner;
  /** Skip git archive materialization (use repoDir directly in unit tests when already isolated). */
  skipArchiveMaterialization?: boolean;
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
  { label: "shell command substitution or chaining", regex: /[;`|&<>]|\$\(/ },
];

/**
 * Produces a strictly secretless environment for offline sandbox execution.
 * Strips all BYOK API keys, OIDC tokens, cloud credentials, and CI secrets.
 */
export function buildSanitizedSandboxEnv(
  baseEnv: Record<string, string | undefined>,
  sandboxHome: string,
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
  };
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
  return { bin, args };
}

export function computeDirectoryDigest(dirPath: string): string | undefined {
  if (!dirPath || !existsSync(dirPath)) return undefined;
  const hash = createHash("sha256");
  const walk = (current: string, prefix: string): void => {
    const entries = readdirSync(current).sort();
    for (const name of entries) {
      const full = join(current, name);
      const rel = prefix ? `${prefix}/${name}` : name;
      const st = statSync(full);
      if (st.isDirectory()) {
        walk(full, rel);
      } else if (st.isFile()) {
        hash.update(rel, "utf8");
        hash.update("\0");
        hash.update(readFileSync(full));
        hash.update("\0");
      }
    }
  };
  walk(dirPath, "");
  return `sha256:${hash.digest("hex")}`;
}

export const defaultSandboxCommandRunner: SandboxCommandRunner = {
  isToolAvailable(bin: string): boolean {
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
      maxBuffer: maxOutputBytes * 4,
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
  const archive = execFileSync("git", ["-C", repoDir, "archive", "--format=tar", treeSha], {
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
  const transcriptBody = params.results
    .map((r) =>
      [
        `--- TOOL [${r.tier}] ${r.tool}: ${r.command} (exit=${r.exitCode}, ${r.durationMs}ms) ---`,
        r.stdout.trim() ? `STDOUT:\n${r.stdout.trim()}` : "STDOUT: (empty)",
        r.stderr.trim() ? `STDERR:\n${r.stderr.trim()}` : "",
      ]
        .filter(Boolean)
        .join("\n"),
    )
    .join("\n\n");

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

/**
 * Executes profile-scoped offline scanners (`scan`), PoC tests (`poc`), and optional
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
    };
  }

  const runner = options.commandRunner ?? defaultSandboxCommandRunner;
  const timeoutMs = options.timeoutMs ?? 30_000;
  const maxOutputBytes = options.maxOutputBytes ?? 32_768;
  const vulnDbDigest = options.vulnDbDir ? computeDirectoryDigest(options.vulnDbDir) : undefined;

  let tempDir: string | undefined;
  let workDir = options.repoDir;
  if (!options.skipArchiveMaterialization) {
    tempDir = materializeGitTreeIntoTempDir(options.repoDir, options.treeSha);
    workDir = tempDir;
  }

  const sandboxHome = mkdtempSync(join(tmpdir(), "23sec-sandbox-home-"));
  const sandboxEnv = buildSanitizedSandboxEnv(process.env, sandboxHome);
  const results: SandboxCommandResult[] = [];
  const capabilitiesExecuted = new Set<RunnerCapability>();
  const toolsExecuted = new Set<string>();
  let testsPassed = 0;
  let testsFailed = 0;

  try {
    // Tier 1: Bundled offline security scanners (`scan`)
    if (capabilities.includes("scan")) {
      const scanSpecs: Array<{ tool: string; bin: string; args: string[] }> = [
        { tool: "trivy", bin: "trivy", args: ["fs", "--offline-scan", "--scanners", "vuln,misconfig,secret", "--format", "json", "--quiet", "."] },
        { tool: "osv-scanner", bin: "osv-scanner", args: ["scan", "--offline", "--format", "json", "."] },
        { tool: "gitleaks", bin: "gitleaks", args: ["detect", "--no-git", "--redact", "--source", ".", "--exit-code", "0"] },
        { tool: "semgrep", bin: "semgrep", args: ["scan", "--metrics=off", "--json", "--quiet", "."] },
      ];

      for (const spec of scanSpecs) {
        if (!runner.isToolAvailable(spec.bin)) continue;
        capabilitiesExecuted.add("scan");
        toolsExecuted.add(spec.tool);
        const execRes = runner.run({
          bin: spec.bin,
          args: spec.args,
          cwd: workDir,
          env: sandboxEnv,
          timeoutMs,
          maxOutputBytes,
        });
        results.push({
          id: `scan-${spec.tool}`,
          tier: "scan",
          tool: spec.tool,
          command: `${spec.bin} ${spec.args.join(" ")}`,
          ...execRes,
        });
      }
    }

    // Tier 2: Targeted security PoCs (`poc`)
    if (capabilities.includes("poc") && options.pocCommands && options.pocCommands.length > 0) {
      capabilitiesExecuted.add("poc");
      let idx = 0;
      for (const rawCmd of options.pocCommands) {
        idx += 1;
        const parsed = parseSafeSandboxCommand(rawCmd);
        if (!runner.isToolAvailable(parsed.bin)) continue;
        toolsExecuted.add(`poc:${parsed.bin}`);
        const execRes = runner.run({
          bin: parsed.bin,
          args: parsed.args,
          cwd: workDir,
          env: sandboxEnv,
          timeoutMs,
          maxOutputBytes,
        });
        if (execRes.exitCode === 0) testsPassed += 1;
        else testsFailed += 1;
        results.push({
          id: `poc-${idx}`,
          tier: "poc",
          tool: `poc:${parsed.bin}`,
          command: rawCmd.trim(),
          ...execRes,
        });
      }
    }

    // Tier 3: Repo test suite / quality gate (`repo-tests`)
    if (capabilities.includes("repo-tests") && options.repoTestCommand?.trim()) {
      const parsed = parseSafeSandboxCommand(options.repoTestCommand);
      if (runner.isToolAvailable(parsed.bin)) {
        capabilitiesExecuted.add("repo-tests");
        toolsExecuted.add(`test:${parsed.bin}`);
        const execRes = runner.run({
          bin: parsed.bin,
          args: parsed.args,
          cwd: workDir,
          env: sandboxEnv,
          timeoutMs: Math.max(timeoutMs, 60_000),
          maxOutputBytes,
        });
        if (execRes.exitCode === 0) testsPassed += 1;
        else testsFailed += 1;
        results.push({
          id: "repo-tests-1",
          tier: "repo-tests",
          tool: `test:${parsed.bin}`,
          command: options.repoTestCommand.trim(),
          ...execRes,
        });
      }
    }
  } finally {
    if (tempDir) {
      rmSync(tempDir, { recursive: true, force: true });
    }
    rmSync(sandboxHome, { recursive: true, force: true });
  }

  if (results.length === 0) {
    return {
      metadata: {
        capabilitiesExecuted: Array.from(capabilitiesExecuted),
        toolsExecuted: Array.from(toolsExecuted),
        ...(vulnDbDigest ? { vulnDbDigest } : {}),
        testsPassed,
        testsFailed,
      },
      transcriptBody: "",
      results,
    };
  }

  const { transcriptBody, opening } = buildToolTranscriptCommitment({
    commitSha: options.commitSha,
    treeSha: options.treeSha,
    results,
    vulnDbDigest,
  });

  return {
    metadata: {
      capabilitiesExecuted: Array.from(capabilitiesExecuted),
      toolsExecuted: Array.from(toolsExecuted),
      ...(vulnDbDigest ? { vulnDbDigest } : {}),
      toolTranscriptCommitment: opening.toolTranscriptCommitment,
      testsPassed,
      testsFailed,
    },
    transcriptBody,
    opening,
    results,
  };
}
