import { realpathSync } from "node:fs";
import { isIP } from "node:net";
import { resolve, sep } from "node:path";

/**
 * Returns a workspace-scoped Git `-c safe.directory=<canonicalPath>` argument pair
 * (never wildcard `*`), matching Git's internal realpath check across Linux and macOS.
 */
export function gitSafeDirArgs(repoDir: string): string[] {
  const abs = resolve(repoDir);
  let canonical = abs;
  try {
    canonical = realpathSync(abs);
  } catch {
    // Directory may not exist yet in negative unit tests; fall back to resolved absolute path.
  }
  return ["-c", `safe.directory=${canonical}`];
}

/**
 * Validates that a relative path inside an evidence vault cannot escape its extraction root.
 * Rejects null bytes, control chars, backslashes, leading slashes, Windows drive prefixes,
 * empty segments, `.` segments, and `..` traversal segments.
 */
export function assertSafeVaultRelativePath(filePath: string): string {
  if (typeof filePath !== "string" || filePath.length === 0) {
    throw new Error("Unsafe evidence vault path: path must be a non-empty string.");
  }
  if (/[\x00-\x1f\x7f]/.test(filePath)) {
    throw new Error(`Unsafe evidence vault path "${filePath}": control or null characters are forbidden.`);
  }
  if (filePath.includes("\\")) {
    throw new Error(`Unsafe evidence vault path "${filePath}": backslashes are forbidden.`);
  }
  if (filePath.startsWith("/") || /^[A-Za-z]:/.test(filePath)) {
    throw new Error(`Unsafe evidence vault path "${filePath}": absolute or drive-prefixed paths are forbidden.`);
  }
  const segments = filePath.split("/");
  for (const seg of segments) {
    if (seg.length === 0 || seg === "." || seg === "..") {
      throw new Error(`Unsafe evidence vault path "${filePath}": traversal or empty path segment detected.`);
    }
  }
  return filePath;
}

/**
 * Resolves a vault entry path under `outDir` and enforces strict containment within `outDir`.
 */
export function resolveSafeVaultExtractPath(outDir: string, filePath: string): string {
  assertSafeVaultRelativePath(filePath);
  const resolvedOutDir = resolve(outDir);
  const dest = resolve(resolvedOutDir, filePath);
  const prefix = resolvedOutDir.endsWith(sep) ? resolvedOutDir : `${resolvedOutDir}${sep}`;
  if (!dest.startsWith(prefix)) {
    throw new Error(`Path traversal rejected: "${filePath}" resolves outside "${resolvedOutDir}".`);
  }
  return dest;
}

const EVIDENCE_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const DISALLOWED_EVIDENCE_BRANCHES = new Set(["main", "master"]);

/**
 * Strictly validates an evidence Git branch name, blocking option injection (`-...`),
 * path/refspec traversal (`..`, `@{`), control characters, and default branches (`main`, `master`).
 */
export function validateEvidenceGitBranch(branch: string): string {
  const trimmed = branch.trim();
  if (
    !EVIDENCE_BRANCH_RE.test(trimmed) ||
    trimmed.includes("..") ||
    trimmed.includes("@{") ||
    trimmed.includes("//") ||
    trimmed.endsWith("/") ||
    trimmed.endsWith(".") ||
    trimmed.endsWith(".lock") ||
    trimmed.split("/").some((seg) => seg.startsWith(".") || seg.endsWith(".lock")) ||
    DISALLOWED_EVIDENCE_BRANCHES.has(trimmed.toLowerCase())
  ) {
    throw new Error(
      `Invalid evidence Git branch "${branch}". Must match /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/, must not contain "..", "@{", or leading "-", and cannot target "main" or "master".`,
    );
  }
  return trimmed;
}

const ALLOWED_GIT_SCM_HOSTS = new Set([
  "github.com",
  "gitlab.com",
  "bitbucket.org",
  "dev.azure.com",
  "ssh.dev.azure.com",
]);

function isAllowedScmHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (ALLOWED_GIT_SCM_HOSTS.has(lower)) return true;
  if (lower.endsWith(".visualstudio.com") && lower.length > ".visualstudio.com".length) {
    return /^[a-z0-9][a-z0-9-]{0,62}\.visualstudio\.com$/.test(lower);
  }
  return false;
}

/**
 * Validates an HTTPS Git remote URL against strict allowlisted SCM hosts and SSRF guards.
 * Used both for explicit remote URLs and for verifying `origin`'s resolved URL before attaching push tokens.
 */
export function validateEvidenceGitRemoteUrl(remoteUrl: string, label = "evidence Git remote"): URL {
  const trimmed = remoteUrl.trim();
  if (!trimmed || trimmed.startsWith("-") || /[\x00-\x1f\x7f\s]/.test(trimmed)) {
    throw new Error(`Invalid ${label}: "${remoteUrl}".`);
  }
  if (/^ext::/i.test(trimmed) || /^file:\/\//i.test(trimmed)) {
    throw new Error(`Unsafe ${label} transport rejected: "${remoteUrl}".`);
  }
  const parsed = assertSafeHttpsEndpointUrl(trimmed, label);
  if (parsed.search || parsed.hash) {
    throw new Error(`Invalid ${label}: query strings and fragments are not permitted in Git remote URLs.`);
  }
  if (!isAllowedScmHostname(parsed.hostname)) {
    throw new Error(
      `Untrusted ${label} host "${parsed.hostname}". Allowed SCM hosts: github.com, gitlab.com, bitbucket.org, dev.azure.com, *.visualstudio.com.`,
    );
  }
  return parsed;
}

/**
 * Validates the `remote` argument passed to `git fetch` / `git push`:
 * allows only `"origin"` or an allowlisted `https://` SCM URL (never leading `-`, `ext::`, `file://`, or `http://`).
 */
export function validateEvidenceGitRemote(remote: string): string {
  const trimmed = remote.trim();
  if (trimmed === "origin") return "origin";
  return validateEvidenceGitRemoteUrl(trimmed, "evidence Git remote").toString();
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split(".").map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts as [number, number, number, number];
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return true; // IETF / TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a >= 224) return true; // multicast + reserved + broadcast
  return false;
}

function parseIpv6Hextets(raw: string): number[] | null {
  let addr = raw.toLowerCase();
  const zoneIdx = addr.indexOf("%");
  if (zoneIdx !== -1) addr = addr.slice(0, zoneIdx);

  // Convert trailing dotted-quad IPv4 (e.g. ::ffff:169.254.169.254) into two hex hextets
  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes(".")) {
    const v4 = addr.slice(lastColon + 1).split(".").map((p) => Number.parseInt(p, 10));
    if (v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = ((v4[0]! << 8) | v4[1]!).toString(16);
    const lo = ((v4[2]! << 8) | v4[3]!).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const sides = addr.split("::");
  if (sides.length > 2) return null;
  const left = sides[0] ? sides[0].split(":").filter(Boolean) : [];
  const right = sides[1] ? sides[1].split(":").filter(Boolean) : [];
  const missing = sides.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (sides.length === 1 && left.length !== 8)) return null;
  const full = [...left, ...Array<string>(missing).fill("0"), ...right];
  if (full.length !== 8) return null;
  const out: number[] = [];
  for (const h of full) {
    if (!/^[0-9a-f]{1,4}$/.test(h)) return null;
    out.push(Number.parseInt(h, 16));
  }
  return out;
}

function isPrivateOrReservedIpv6(ip: string): boolean {
  const hextets = parseIpv6Hextets(ip);
  if (!hextets) return true;
  const [h0, h1, h2, h3, h4, h5, h6, h7] = hextets as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  // :: (unspecified) and ::1 (loopback)
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0 && h6 === 0 && (h7 === 0 || h7 === 1)) {
    return true;
  }
  // IPv4-mapped ::ffff:0:0/96 or IPv4-compatible ::/96
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && (h5 === 0xffff || h5 === 0)) {
    const v4 = `${(h6 >> 8) & 0xff}.${h6 & 0xff}.${(h7 >> 8) & 0xff}.${h7 & 0xff}`;
    return isPrivateOrReservedIpv4(v4);
  }
  // ULA fc00::/7
  if ((h0 & 0xfe00) === 0xfc00) return true;
  // Link-local fe80::/10
  if ((h0 & 0xffc0) === 0xfe80) return true;
  // Multicast ff00::/8
  if ((h0 & 0xff00) === 0xff00) return true;
  return false;
}

function stripIpv6Brackets(hostname: string): string {
  return hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
}

export function isLoopbackHostname(hostname: string): boolean {
  const bare = stripIpv6Brackets(hostname.trim().toLowerCase());
  return bare === "localhost" || bare === "127.0.0.1" || bare === "::1";
}

export function isPrivateOrReservedHostname(hostname: string): boolean {
  const bare = stripIpv6Brackets(hostname.trim().toLowerCase()).replace(/\.$/, "");
  if (!bare) return true;
  if (
    bare === "localhost" ||
    bare.endsWith(".localhost") ||
    bare.endsWith(".local") ||
    bare.endsWith(".internal") ||
    bare === "metadata.google.internal"
  ) {
    return true;
  }
  const ipKind = isIP(bare);
  if (ipKind === 4) return isPrivateOrReservedIpv4(bare);
  if (ipKind === 6) return isPrivateOrReservedIpv6(bare);
  // Reject non-canonical integer/hex/octal single-label IP forms
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(bare)) return true;
  return false;
}

const PUBLIC_DNS_HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

/**
 * Validates a bare public DNS hostname (e.g. `SEC23_OKTA_DOMAIN`), blocking schemes,
 * userinfo, path/query injection, ports, and private/loopback/metadata addresses.
 */
export function assertSafePublicHostname(rawHost: string, label: string): string {
  const trimmed = rawHost.trim();
  if (
    !trimmed ||
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    trimmed.includes("@") ||
    trimmed.includes("?") ||
    trimmed.includes("#") ||
    trimmed.includes(":") ||
    /[\x00-\x1f\x7f\s]/.test(trimmed) ||
    !PUBLIC_DNS_HOSTNAME_RE.test(trimmed) ||
    isPrivateOrReservedHostname(trimmed)
  ) {
    throw new Error(`Invalid or unsafe ${label} hostname "${rawHost}".`);
  }
  return trimmed.toLowerCase();
}

/**
 * Validates an external API or S3/R2 endpoint URL:
 * enforces `https://`, rejects userinfo, and blocks localhost/loopback/RFC1918/link-local/ULA IPs.
 * Set `allowLoopbackHttp: true` ONLY for explicit local dev/test loopback servers.
 */
export function assertSafeHttpsEndpointUrl(
  rawUrl: string,
  label: string,
  options?: { allowLoopbackHttp?: boolean },
): URL {
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed)) {
    throw new Error(`Invalid ${label} URL "${rawUrl}".`);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Malformed ${label} URL "${rawUrl}".`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`Unsafe ${label} URL: embedded credentials/userinfo are forbidden.`);
  }
  if (options?.allowLoopbackHttp && isLoopbackHostname(parsed.hostname)) {
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`Invalid ${label} URL protocol "${parsed.protocol}".`);
    }
    return parsed;
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`Unsafe ${label} URL "${rawUrl}": only https:// endpoints are permitted.`);
  }
  if (isPrivateOrReservedHostname(parsed.hostname)) {
    throw new Error(
      `Unsafe ${label} host "${parsed.hostname}": loopback, private RFC1918, link-local/metadata, and IPv6 ULA addresses are forbidden.`,
    );
  }
  return parsed;
}

/**
 * Linear-time leading/trailing slash trimmer (avoids polynomial regex backtracking).
 */
export function trimSlashes(input: string): string {
  let start = 0;
  let end = input.length;
  while (start < end && input.charCodeAt(start) === 47) start += 1;
  while (end > start && input.charCodeAt(end - 1) === 47) end -= 1;
  return input.slice(start, end);
}

/**
 * Linear-time trailing slash trimmer (avoids polynomial regex backtracking).
 */
export function trimTrailingSlashes(input: string): string {
  let end = input.length;
  while (end > 0 && input.charCodeAt(end - 1) === 47) end -= 1;
  return input.slice(0, end);
}

/**
 * URL-encodes each path segment of a slash-delimited repository path (e.g. `owner/repo` or `group/sub/repo`),
 * rejecting empty or traversal segments.
 */
export function encodeUrlPathSegments(rawPath: string, label = "repository path"): string {
  const cleaned = trimSlashes(rawPath.trim());
  if (!cleaned) {
    throw new Error(`Invalid ${label}: empty path.`);
  }
  const segments = cleaned.split("/");
  const encoded: string[] = [];
  for (const seg of segments) {
    if (!seg || seg === "." || seg === ".." || seg.includes("\\") || /[\x00-\x1f\x7f]/.test(seg)) {
      throw new Error(`Invalid ${label} segment in "${rawPath}".`);
    }
    encoded.push(encodeURIComponent(seg));
  }
  return encoded.join("/");
}

const GITHUB_OUTPUT_RUN_ID_RE = /^run_[a-zA-Z0-9_-]{4,64}$/;
const GITHUB_OUTPUT_STATUS_ALLOWLIST = new Set(["pending_approval", "published", "dry_run"] as const);
const GITHUB_OUTPUT_KEY_RE = /^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$/;

export function validateGitHubOutputRunId(runId: string): string {
  if (typeof runId !== "string" || !GITHUB_OUTPUT_RUN_ID_RE.test(runId)) {
    throw new Error(`Unsafe attestation runId rejected for GITHUB_OUTPUT: "${String(runId).slice(0, 80)}".`);
  }
  return runId;
}

export function validateGitHubOutputStatus(status: string): "pending_approval" | "published" | "dry_run" {
  if (!GITHUB_OUTPUT_STATUS_ALLOWLIST.has(status as "pending_approval" | "published" | "dry_run")) {
    throw new Error(`Unexpected attestation status rejected for GITHUB_OUTPUT: "${String(status).slice(0, 80)}".`);
  }
  return status as "pending_approval" | "published" | "dry_run";
}

export function formatGitHubOutputLine(key: string, value: string): string {
  if (!GITHUB_OUTPUT_KEY_RE.test(key)) {
    throw new Error(`Invalid GITHUB_OUTPUT key "${key}".`);
  }
  if (/[\r\n\0]/.test(value)) {
    throw new Error(`Unsafe newline or NUL character rejected in GITHUB_OUTPUT value for "${key}".`);
  }
  return `${key}=${value}\n`;
}
