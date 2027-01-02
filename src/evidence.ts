import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  scryptSync,
} from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import type { ScmProvider } from "./zktls.js";
import type { SanitizedEvidenceVaultMetadataPayload } from "./sanitizer.js";

export type EvidenceControlStatus = "pass" | "warn" | "fail" | "info";
export type EvidenceSinkKind = "artifact" | "git" | "s3" | "r2" | "gcs";

export interface EvidenceControlRecord {
  id: string;
  framework: string;
  domain: string;
  title: string;
  status: EvidenceControlStatus;
  sourceHost: string;
  sourceEndpoint: string;
  caTrust: "public-ca" | "private-ca" | "local-git";
  summary: string;
  details: ReadonlyArray<{ label: string; value: string }>;
  capturedAt: string;
  rawSnapshotSha256: string;
}

export interface EvidenceArtifactFile {
  path: string;
  contentType: string;
  sha256: string;
  bytes: number;
  contentBase64: string;
}

export interface EvidenceVaultManifest {
  vaultVersion: "23sec.evidence-vault.v1";
  companySlug: string;
  repository: string;
  scmProvider: ScmProvider;
  commitSha: string;
  treeSha: string;
  capturedAt: string;
  frameworks: string[];
  controls: EvidenceControlRecord[];
  files: Array<{ path: string; contentType: string; sha256: string; bytes: number }>;
  bundleSha256: string;
}

export interface EvidenceVaultPayload {
  manifest: EvidenceVaultManifest;
  files: EvidenceArtifactFile[];
}

export interface MlKem768EvidenceKeyPair {
  keyVersion: "23sec.evidence-key.v1";
  alg: "ML-KEM-768";
  publicKeyB64url: string;
  secretKeyB64url: string;
  keyFingerprintSha256: string;
  createdAt: string;
}

export interface SealedEvidenceVaultEnvelope {
  envelopeVersion: "23sec.sealed-vault.v1";
  encryptionAlg: "ML-KEM-768-AES-256-GCM" | "AES-256-GCM-PBKDF2" | "NONE";
  bundleSha256: string;
  capturedAt: string;
  companySlug: string;
  repository: string;
  commitSha: string;
  treeSha: string;
  controlsEvaluated: number;
  controlsPassed: number;
  controlsFailed: number;
  frameworks: string[];
  kemCipherTextB64url?: string;
  keyFingerprintSha256?: string;
  kdfSaltB64url?: string;
  ivB64url?: string;
  authTagB64url?: string;
  ciphertextB64url?: string;
  plaintextPayload?: EvidenceVaultPayload;
}

export interface CollectEvidenceOptions {
  companySlug: string;
  repository: string;
  scmProvider: ScmProvider;
  repoDir: string;
  commitSha: string;
  treeSha: string;
  profiles: readonly string[];
  /** Capture SOC 2 / ISO 27001 / SDLC / Access & Identity screenshots & controls (default true). */
  includeControlScreenshots?: boolean;
  /** Additional private audit artifacts (compliance-report.md, SARIF, zkTLS openings, sandbox transcripts) to seal inside the encrypted vault. */
  extraFiles?: ReadonlyArray<{ path: string; contentType: string; content: Buffer | string }>;
  env?: Record<string, string | undefined>;
  fetchImpl?: typeof fetch;
  now?: Date;
}

function sha256HexBuf(data: string | Buffer | Uint8Array): string {
  return `sha256:${createHash("sha256").update(data).digest("hex")}`;
}

function toBase64Url(buf: Buffer | Uint8Array): string {
  return Buffer.from(buf).toString("base64url");
}

function fromBase64Url(str: string): Buffer {
  return Buffer.from(str, "base64url");
}

function escapeXml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function runGitSafe(repoDir: string, args: string[]): string {
  try {
    return execFileSync("git", ["-c", "safe.directory=*", ...args], {
      cwd: repoDir,
      encoding: "utf8",
      timeout: 5000,
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  } catch {
    return "";
  }
}

/**
 * Generates a NIST FIPS 203 ML-KEM-768 post-quantum encryption keypair for sealing
 * SOC 2 / ISO 27001 evidence vaults inside the customer's CI runner.
 */
export function generateEvidenceKeyPair(now = new Date()): MlKem768EvidenceKeyPair {
  const seed = randomBytes(ml_kem768.lengths.seed ?? 64);
  const { publicKey, secretKey } = ml_kem768.keygen(seed);
  return {
    keyVersion: "23sec.evidence-key.v1",
    alg: "ML-KEM-768",
    publicKeyB64url: toBase64Url(publicKey),
    secretKeyB64url: toBase64Url(secretKey),
    keyFingerprintSha256: sha256HexBuf(publicKey),
    createdAt: now.toISOString(),
  };
}

/**
 * Renders a deterministic, high-DPI, auditor-ready visual evidence screenshot (SVG)
 * proving AICPA SOC 2 IPE (Completeness & Accuracy): UTC timestamp, verified source host,
 * Git commit/tree lock, visual control status badges, and raw SHA-256 hash footer.
 */
export function renderEvidenceScreenshotSvg(params: {
  companySlug: string;
  repository: string;
  commitSha: string;
  treeSha: string;
  sectionTitle: string;
  controls: readonly EvidenceControlRecord[];
  capturedAt: string;
}): string {
  const width = 1040;
  const rowHeight = 92;
  const headerHeight = 148;
  const footerHeight = 64;
  const height = headerHeight + Math.max(1, params.controls.length) * rowHeight + footerHeight + 28;

  const badgeColors: Record<EvidenceControlStatus, { bg: string; border: string; text: string; label: string }> = {
    pass: { bg: "#ecfdf5", border: "#6ee7b7", text: "#047857", label: "PASS" },
    warn: { bg: "#fffbeb", border: "#fcd34d", text: "#b45309", label: "WARN" },
    fail: { bg: "#fef2f2", border: "#fca5a5", text: "#b91c1c", label: "FAIL" },
    info: { bg: "#eff6ff", border: "#93c5fd", text: "#1d4ed8", label: "INFO" },
  };

  const rowsSvg = params.controls
    .map((ctrl, idx) => {
      const y = headerHeight + 16 + idx * rowHeight;
      const badge = badgeColors[ctrl.status];
      const detailSummary = ctrl.details
        .slice(0, 3)
        .map((d) => `${d.label}: ${d.value}`)
        .join("  ·  ")
        .slice(0, 128);
      return `
  <g transform="translate(28, ${y})">
    <rect x="0" y="0" width="${width - 56}" height="${rowHeight - 12}" rx="10" fill="#ffffff" stroke="#e2e8f0" stroke-width="1" />
    <rect x="16" y="16" width="68" height="24" rx="12" fill="${badge.bg}" stroke="${badge.border}" stroke-width="1" />
    <text x="50" y="32" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="11" font-weight="700" fill="${badge.text}">${badge.label}</text>
    <text x="98" y="29" font-family="Inter, system-ui, sans-serif" font-size="14" font-weight="700" fill="#0f172a">${escapeXml(ctrl.id)} — ${escapeXml(ctrl.title)}</text>
    <text x="98" y="49" font-family="Inter, system-ui, sans-serif" font-size="12" fill="#334155">${escapeXml(ctrl.summary.slice(0, 120))}</text>
    <text x="98" y="67" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10.5" fill="#64748b">${escapeXml(detailSummary || `${ctrl.sourceHost}${ctrl.sourceEndpoint}`)}</text>
    <text x="${width - 72}" y="28" text-anchor="end" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10.5" fill="#475569">${escapeXml(ctrl.sourceHost)} (${escapeXml(ctrl.caTrust)})</text>
    <text x="${width - 72}" y="48" text-anchor="end" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10" fill="#64748b">${escapeXml(ctrl.rawSnapshotSha256.slice(0, 26))}…</text>
  </g>`;
    })
    .join("");

  const passed = params.controls.filter((c) => c.status === "pass").length;
  const failed = params.controls.filter((c) => c.status === "fail").length;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="${escapeXml(params.sectionTitle)}">
  <rect width="${width}" height="${height}" fill="#f8fafc" />
  <rect x="0" y="0" width="${width}" height="${headerHeight}" fill="#0f172a" />
  <text x="28" y="34" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="11.5" font-weight="700" fill="#a78bfa">23SECURITY CRYPTO-SEALED AUDITOR EVIDENCE · AICPA IPE VERIFIABLE</text>
  <text x="28" y="66" font-family="Inter, system-ui, sans-serif" font-size="22" font-weight="800" fill="#ffffff">${escapeXml(params.sectionTitle)}</text>
  <text x="28" y="94" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="12" fill="#cbd5e1">Company: ${escapeXml(params.companySlug)}  ·  Repo: ${escapeXml(params.repository)}  ·  UTC: ${escapeXml(params.capturedAt)}</text>
  <text x="28" y="118" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="11.5" fill="#94a3b8">Git Lock: commit=${escapeXml(params.commitSha.slice(0, 12))}  tree=${escapeXml(params.treeSha.slice(0, 12))}  ·  Controls: ${params.controls.length} total (${passed} pass, ${failed} fail)</text>
  ${rowsSvg}
  <line x1="28" y1="${height - footerHeight}" x2="${width - 28}" y2="${height - footerHeight}" stroke="#cbd5e1" stroke-width="1" />
  <text x="28" y="${height - 34}" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="11" fill="#475569">Sealed locally in customer CI (zero raw PII/screenshots sent to 23Security) · Verify offline with: npx 23sec-verify --open-evidence</text>
  <text x="28" y="${height - 16}" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10.5" fill="#64748b">Bound into NIST FIPS 204 ML-DSA-87 attestation via evidenceBundleSha256 · Post-Quantum Vault (ML-KEM-768 + AES-256-GCM)</text>
</svg>
`;
}

function renderAuditorPacketHtml(manifest: EvidenceVaultManifest, svgFilenames: readonly string[]): string {
  const images = svgFilenames
    .map(
      (f) =>
        `<section style="margin-bottom:28px;border:1px solid #cbd5e1;border-radius:12px;overflow:hidden;background:#fff"><img src="./${escapeXml(f)}" alt="${escapeXml(f)}" style="width:100%;display:block" /></section>`,
    )
    .join("\n");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>23Security Auditor Evidence Packet — ${escapeXml(manifest.companySlug)}</title>
  <style>body{font-family:Inter,system-ui,sans-serif;background:#f1f5f9;color:#0f172a;margin:0;padding:24px;max-width:1100px;margin-inline:auto}h1{margin:0 0 8px}code{font-family:ui-monospace,monospace;font-size:12px}</style>
</head>
<body>
  <h1>23Security Auditor Evidence Packet — ${escapeXml(manifest.companySlug)}</h1>
  <p>Repository: <code>${escapeXml(manifest.repository)}</code> · Commit: <code>${escapeXml(manifest.commitSha)}</code> · Captured: <code>${escapeXml(manifest.capturedAt)}</code> · Bundle SHA-256: <code>${escapeXml(manifest.bundleSha256)}</code></p>
  ${images}
</body>
</html>
`;
}

async function fetchJsonReadOnly(
  url: string,
  headers: Record<string, string>,
  fetchImpl: typeof fetch,
): Promise<{ ok: boolean; status: number; rawText: string; data?: unknown }> {
  try {
    const res = await fetchImpl(url, { method: "GET", headers });
    const rawText = await res.text();
    if (!res.ok) return { ok: false, status: res.status, rawText };
    return { ok: true, status: res.status, rawText, data: JSON.parse(rawText) as unknown };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      rawText: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Collects universal SDLC (CC8), Access & Identity (CC6), and Cloud/Operations (CC7)
 * evidence across GitHub, GitLab, Bitbucket, Azure DevOps, Jenkins/self-hosted Git,
 * plus optional read-only IdP/Cloud API connectors (Okta, Entra ID, Cloudflare, 23Pass).
 */
export async function collectComplianceEvidence(
  options: CollectEvidenceOptions,
): Promise<EvidenceVaultPayload> {
  const env = options.env ?? process.env;
  const fetchImpl = options.fetchImpl ?? fetch;
  const capturedAt = (options.now ?? new Date()).toISOString();
  const includeControlScreenshots = options.includeControlScreenshots !== false;
  const controls: EvidenceControlRecord[] = [];
  const rawTranscripts: Array<{ name: string; content: string }> = [];

  if (includeControlScreenshots) {
  // 1. Universal Git SDLC Evidence (works offline across ALL 5 SCMs + Jenkins / bare Git)
  const recentLog = runGitSafe(options.repoDir, [
    "log",
    "-n",
    "10",
    "--pretty=format:%H|%G?|%an|%cn|%cI|%s",
    options.commitSha,
  ]);
  const commits = recentLog ? recentLog.split("\n").filter(Boolean) : [];
  const signedCount = commits.filter((line) => {
    const sig = line.split("|")[1];
    return sig === "G" || sig === "U";
  }).length;
  const separatedCommitterCount = commits.filter((line) => {
    const parts = line.split("|");
    return parts[2] && parts[3] && parts[2] !== parts[3];
  }).length;

  const hasCodeowners =
    existsSync(join(options.repoDir, "CODEOWNERS")) ||
    existsSync(join(options.repoDir, ".github", "CODEOWNERS")) ||
    existsSync(join(options.repoDir, ".gitlab", "CODEOWNERS"));
  const hasSecurityMd =
    existsSync(join(options.repoDir, "SECURITY.md")) ||
    existsSync(join(options.repoDir, ".github", "SECURITY.md"));

  const gitRaw = JSON.stringify(
    {
      scmProvider: options.scmProvider,
      repository: options.repository,
      commitSha: options.commitSha,
      treeSha: options.treeSha,
      sampleSize: commits.length,
      signedCommits: signedCount,
      separatedAuthorCommitter: separatedCommitterCount,
      hasCodeowners,
      hasSecurityMd,
    },
    null,
    2,
  );
  rawTranscripts.push({ name: "raw/git-sdlc.json", content: gitRaw });

  controls.push({
    id: "CC8.1-GIT",
    framework: "soc2-type2",
    domain: "SDLC & Change Management",
    title: "Git Commit Provenance & Code Ownership Controls",
    status: hasCodeowners || signedCount > 0 ? "pass" : "warn",
    sourceHost: options.scmProvider === "github" ? "github.com" : options.scmProvider,
    sourceEndpoint: `git://${options.repository}@${options.commitSha.slice(0, 12)}`,
    caTrust: "local-git",
    summary: `Sampled ${commits.length} commits (${signedCount} cryptographically signed; ${separatedCommitterCount} author≠committer; CODEOWNERS=${hasCodeowners ? "present" : "missing"}).`,
    details: [
      { label: "Sampled Commits", value: String(commits.length) },
      { label: "Signed Commits", value: `${signedCount}/${commits.length}` },
      { label: "CODEOWNERS", value: hasCodeowners ? "Present" : "Not Found" },
      { label: "SECURITY.md", value: hasSecurityMd ? "Present" : "Not Found" },
    ],
    capturedAt,
    rawSnapshotSha256: sha256HexBuf(gitRaw),
  });

  // 2. SCM Provider API Controls (GitHub / GitLab / Bitbucket / Azure DevOps)
  const ghToken = (env.SEC23_GITHUB_READONLY_TOKEN ?? env.GITHUB_TOKEN ?? "").trim();
  if (options.scmProvider === "github" && ghToken && options.repository.includes("/")) {
    const repoPath = options.repository.replace(/^github\.com\//i, "");
    const [owner] = repoPath.split("/");
    const ghHeaders = {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${ghToken}`,
      "User-Agent": "23sec-runner/1.0",
    };

    const branchName = (env.GITHUB_REF_NAME ?? "main").trim() || "main";
    const protRes = await fetchJsonReadOnly(
      `https://api.github.com/repos/${repoPath}/branches/${encodeURIComponent(branchName)}/protection`,
      ghHeaders,
      fetchImpl,
    );
    rawTranscripts.push({ name: "raw/github-branch-protection.json", content: protRes.rawText });
    const prot = (protRes.data ?? {}) as {
      required_pull_request_reviews?: { required_approving_review_count?: number; dismiss_stale_reviews?: boolean };
      enforce_admins?: { enabled?: boolean };
      allow_force_pushes?: { enabled?: boolean };
    };
    const minApprovals = prot.required_pull_request_reviews?.required_approving_review_count ?? 0;
    const forcePushBlocked = prot.allow_force_pushes?.enabled !== true;
    controls.push({
      id: "CC8.1-BRANCH",
      framework: "soc2-type2",
      domain: "SDLC & Change Management",
      title: `GitHub Branch Protection (${branchName})`,
      status: protRes.ok && minApprovals >= 1 && forcePushBlocked ? "pass" : protRes.ok ? "warn" : "info",
      sourceHost: "api.github.com",
      sourceEndpoint: `/repos/${repoPath}/branches/${branchName}/protection`,
      caTrust: "public-ca",
      summary: protRes.ok
        ? `Branch protection active: min approvals=${minApprovals}, force pushes ${forcePushBlocked ? "blocked" : "allowed"}, enforce admins=${Boolean(prot.enforce_admins?.enabled)}.`
        : `Branch protection endpoint returned HTTP ${protRes.status} (configure read-only Administration scope for full capture).`,
      details: [
        { label: "Min Approvals", value: String(minApprovals) },
        { label: "Force Push", value: forcePushBlocked ? "Blocked" : "Allowed" },
        { label: "Enforce Admins", value: String(Boolean(prot.enforce_admins?.enabled)) },
      ],
      capturedAt,
      rawSnapshotSha256: sha256HexBuf(protRes.rawText),
    });

    if (owner) {
      const orgRes = await fetchJsonReadOnly(`https://api.github.com/orgs/${owner}`, ghHeaders, fetchImpl);
      if (orgRes.ok) {
        rawTranscripts.push({ name: "raw/github-org-access.json", content: orgRes.rawText });
        const orgData = orgRes.data as { two_factor_requirement_enabled?: boolean; default_repository_permission?: string };
        const mfaEnforced = orgData.two_factor_requirement_enabled === true;
        controls.push({
          id: "CC6.1-GH-MFA",
          framework: "soc2-type2",
          domain: "Access & Identity Controls",
          title: "GitHub Organization 2FA & Base Permissions",
          status: mfaEnforced ? "pass" : "fail",
          sourceHost: "api.github.com",
          sourceEndpoint: `/orgs/${owner}`,
          caTrust: "public-ca",
          summary: `Org 2FA enforcement: ${mfaEnforced ? "REQUIRED" : "NOT ENFORCED"} · Default repo permission: ${orgData.default_repository_permission ?? "unknown"}.`,
          details: [
            { label: "2FA Required", value: mfaEnforced ? "Yes" : "No" },
            { label: "Default Permission", value: orgData.default_repository_permission ?? "unknown" },
          ],
          capturedAt,
          rawSnapshotSha256: sha256HexBuf(orgRes.rawText),
        });
      }
    }
  }

  // GitLab API branch protection
  const glToken = (env.SEC23_GITLAB_READONLY_TOKEN ?? "").trim();
  const glApiBase = (env.CI_API_V4_URL ?? "https://gitlab.com/api/v4").replace(/\/+$/, "");
  const glProjectId = (env.CI_PROJECT_ID ?? "").trim();
  if (options.scmProvider === "gitlab" && glToken && glProjectId) {
    const glUrl = `${glApiBase}/projects/${encodeURIComponent(glProjectId)}/protected_branches`;
    const glRes = await fetchJsonReadOnly(glUrl, { "PRIVATE-TOKEN": glToken }, fetchImpl);
    rawTranscripts.push({ name: "raw/gitlab-protected-branches.json", content: glRes.rawText });
    const list = Array.isArray(glRes.data) ? glRes.data : [];
    const glHost = new URL(glApiBase).hostname;
    controls.push({
      id: "CC8.1-GITLAB",
      framework: "soc2-type2",
      domain: "SDLC & Change Management",
      title: "GitLab Protected Branches & Merge Controls",
      status: glRes.ok && list.length > 0 ? "pass" : "warn",
      sourceHost: glHost,
      sourceEndpoint: `/projects/${glProjectId}/protected_branches`,
      caTrust: glHost === "gitlab.com" ? "public-ca" : "private-ca",
      summary: glRes.ok
        ? `${list.length} protected branch rule(s) active on GitLab project ${glProjectId}.`
        : `GitLab API returned HTTP ${glRes.status}.`,
      details: [{ label: "Protected Rules", value: String(list.length) }],
      capturedAt,
      rawSnapshotSha256: sha256HexBuf(glRes.rawText),
    });
  }

  // Bitbucket Cloud API branch restrictions
  const bbToken = (env.SEC23_BITBUCKET_READONLY_TOKEN ?? "").trim();
  if (options.scmProvider === "bitbucket" && bbToken) {
    const bbPath = options.repository.replace(/^bitbucket\.org\//i, "");
    const bbUrl = `https://api.bitbucket.org/2.0/repositories/${bbPath}/branch-restrictions`;
    const bbRes = await fetchJsonReadOnly(bbUrl, { Authorization: `Bearer ${bbToken}` }, fetchImpl);
    rawTranscripts.push({ name: "raw/bitbucket-branch-restrictions.json", content: bbRes.rawText });
    const values = Array.isArray((bbRes.data as { values?: unknown[] } | undefined)?.values)
      ? ((bbRes.data as { values: unknown[] }).values)
      : [];
    controls.push({
      id: "CC8.1-BITBUCKET",
      framework: "soc2-type2",
      domain: "SDLC & Change Management",
      title: "Bitbucket Branch Restrictions & PR Checks",
      status: bbRes.ok && values.length > 0 ? "pass" : "warn",
      sourceHost: "api.bitbucket.org",
      sourceEndpoint: `/2.0/repositories/${bbPath}/branch-restrictions`,
      caTrust: "public-ca",
      summary: bbRes.ok
        ? `${values.length} branch restriction rule(s) active on ${bbPath}.`
        : `Bitbucket API returned HTTP ${bbRes.status}.`,
      details: [{ label: "Restriction Rules", value: String(values.length) }],
      capturedAt,
      rawSnapshotSha256: sha256HexBuf(bbRes.rawText),
    });
  }

  // Azure DevOps branch policy configurations
  const adoToken = (env.SEC23_AZURE_DEVOPS_READONLY_TOKEN ?? "").trim();
  const adoOrgProject = (env.SEC23_AZURE_DEVOPS_PROJECT_URL ?? "").trim().replace(/\/+$/, "");
  if (options.scmProvider === "azure_devops" && adoToken && adoOrgProject) {
    const adoUrl = `${adoOrgProject}/_apis/policy/configurations?api-version=7.1`;
    const adoAuth = `Basic ${Buffer.from(`:${adoToken}`).toString("base64")}`;
    const adoRes = await fetchJsonReadOnly(adoUrl, { Authorization: adoAuth }, fetchImpl);
    rawTranscripts.push({ name: "raw/azure-devops-policies.json", content: adoRes.rawText });
    const count = Number((adoRes.data as { count?: number } | undefined)?.count ?? 0);
    controls.push({
      id: "CC8.1-ADO",
      framework: "soc2-type2",
      domain: "SDLC & Change Management",
      title: "Azure DevOps Branch Policy Configurations",
      status: adoRes.ok && count > 0 ? "pass" : "warn",
      sourceHost: new URL(adoUrl).hostname,
      sourceEndpoint: "/_apis/policy/configurations",
      caTrust: "public-ca",
      summary: adoRes.ok
        ? `${count} active Azure DevOps branch policy configuration(s) captured.`
        : `Azure DevOps API returned HTTP ${adoRes.status}.`,
      details: [{ label: "Policy Count", value: String(count) }],
      capturedAt,
      rawSnapshotSha256: sha256HexBuf(adoRes.rawText),
    });
  }

  // 3. Optional External Identity & Cloud Access Control Connectors (CC6 / CC7 — provider-agnostic)
  const oktaDomain = (env.SEC23_OKTA_DOMAIN ?? "").trim().replace(/^https?:\/\//i, "").replace(/\/+$/, "");
  const oktaToken = (env.SEC23_OKTA_READONLY_TOKEN ?? "").trim();
  if (oktaDomain && oktaToken) {
    const oktaUrl = `https://${oktaDomain}/api/v1/policies?type=MFA_ENROLL`;
    const oktaRes = await fetchJsonReadOnly(
      oktaUrl,
      { Authorization: `SSWS ${oktaToken}`, Accept: "application/json" },
      fetchImpl,
    );
    rawTranscripts.push({ name: "raw/okta-mfa-policies.json", content: oktaRes.rawText });
    const policies = Array.isArray(oktaRes.data) ? oktaRes.data : [];
    const activePolicies = policies.filter((p) => (p as { status?: string }).status === "ACTIVE").length;
    controls.push({
      id: "CC6.1-OKTA",
      framework: "soc2-type2",
      domain: "Access & Identity Controls",
      title: "Okta MFA Enrollment Policy Verification",
      status: oktaRes.ok && activePolicies > 0 ? "pass" : "fail",
      sourceHost: oktaDomain,
      sourceEndpoint: "/api/v1/policies?type=MFA_ENROLL",
      caTrust: "public-ca",
      summary: oktaRes.ok
        ? `${activePolicies} active MFA enrollment policy/policies verified in Okta.`
        : `Okta API returned HTTP ${oktaRes.status}.`,
      details: [
        { label: "Active MFA Policies", value: String(activePolicies) },
        { label: "Total Policies", value: String(policies.length) },
      ],
      capturedAt,
      rawSnapshotSha256: sha256HexBuf(oktaRes.rawText),
    });
  }

  const entraToken = (env.SEC23_ENTRA_READONLY_TOKEN ?? "").trim();
  if (entraToken) {
    const entraUrl = "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies";
    const entraRes = await fetchJsonReadOnly(
      entraUrl,
      { Authorization: `Bearer ${entraToken}`, Accept: "application/json" },
      fetchImpl,
    );
    rawTranscripts.push({ name: "raw/entra-conditional-access.json", content: entraRes.rawText });
    const caPolicies = Array.isArray((entraRes.data as { value?: unknown[] } | undefined)?.value)
      ? ((entraRes.data as { value: unknown[] }).value)
      : [];
    const enabledCount = caPolicies.filter((p) => (p as { state?: string }).state === "enabled").length;
    controls.push({
      id: "CC6.1-ENTRA",
      framework: "soc2-type2",
      domain: "Access & Identity Controls",
      title: "Microsoft Entra ID Conditional Access Policies",
      status: entraRes.ok && enabledCount > 0 ? "pass" : "warn",
      sourceHost: "graph.microsoft.com",
      sourceEndpoint: "/v1.0/identity/conditionalAccess/policies",
      caTrust: "public-ca",
      summary: entraRes.ok
        ? `${enabledCount}/${caPolicies.length} Conditional Access policy/policies enabled in Entra ID.`
        : `Microsoft Graph returned HTTP ${entraRes.status}.`,
      details: [
        { label: "Enabled Policies", value: String(enabledCount) },
        { label: "Total Policies", value: String(caPolicies.length) },
      ],
      capturedAt,
      rawSnapshotSha256: sha256HexBuf(entraRes.rawText),
    });
  }

  const cfToken = (env.SEC23_CF_READONLY_TOKEN ?? "").trim();
  const cfAccountId = (env.SEC23_CF_ACCOUNT_ID ?? "").trim();
  if (cfToken && cfAccountId) {
    const cfUrl = `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(cfAccountId)}`;
    const cfRes = await fetchJsonReadOnly(
      cfUrl,
      { Authorization: `Bearer ${cfToken}`, Accept: "application/json" },
      fetchImpl,
    );
    rawTranscripts.push({ name: "raw/cloudflare-account-security.json", content: cfRes.rawText });
    const enforceTwoFactor = Boolean(
      (cfRes.data as { result?: { settings?: { enforce_twofactor?: boolean } } } | undefined)?.result?.settings
        ?.enforce_twofactor,
    );
    controls.push({
      id: "CC6.1-CLOUDFLARE",
      framework: "soc2-type2",
      domain: "Access & Identity Controls",
      title: "Cloudflare Account 2FA Enforcement",
      status: cfRes.ok && enforceTwoFactor ? "pass" : "fail",
      sourceHost: "api.cloudflare.com",
      sourceEndpoint: `/client/v4/accounts/${cfAccountId}`,
      caTrust: "public-ca",
      summary: cfRes.ok
        ? `Cloudflare account 2FA enforcement: ${enforceTwoFactor ? "ENABLED" : "DISABLED"}.`
        : `Cloudflare API returned HTTP ${cfRes.status}.`,
      details: [{ label: "Enforce 2FA", value: enforceTwoFactor ? "Yes" : "No" }],
      capturedAt,
      rawSnapshotSha256: sha256HexBuf(cfRes.rawText),
    });
  }
  } // end if (includeControlScreenshots)

  // Group controls by domain and render deterministic auditor-ready SVG screenshots
  const byDomain = new Map<string, EvidenceControlRecord[]>();
  for (const c of controls) {
    const arr = byDomain.get(c.domain) ?? [];
    arr.push(c);
    byDomain.set(c.domain, arr);
  }

  const files: EvidenceArtifactFile[] = [];
  const svgFilenames: string[] = [];

  for (const [domain, list] of byDomain.entries()) {
    const slug = domain
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "");
    const fileName = `screenshots/${slug}.svg`;
    const svg = renderEvidenceScreenshotSvg({
      companySlug: options.companySlug,
      repository: options.repository,
      commitSha: options.commitSha,
      treeSha: options.treeSha,
      sectionTitle: `${domain} — Auditor Evidence Snapshot`,
      controls: list,
      capturedAt,
    });
    const buf = Buffer.from(svg, "utf8");
    svgFilenames.push(fileName);
    files.push({
      path: fileName,
      contentType: "image/svg+xml",
      sha256: sha256HexBuf(buf),
      bytes: buf.byteLength,
      contentBase64: buf.toString("base64"),
    });
  }

  for (const raw of rawTranscripts) {
    const buf = Buffer.from(raw.content, "utf8");
    files.push({
      path: raw.name,
      contentType: "application/json",
      sha256: sha256HexBuf(buf),
      bytes: buf.byteLength,
      contentBase64: buf.toString("base64"),
    });
  }

  for (const extra of options.extraFiles ?? []) {
    const safePath = extra.path.replace(/^\/+/, "").replace(/\.\./g, "_");
    if (!safePath) continue;
    const buf = Buffer.isBuffer(extra.content) ? extra.content : Buffer.from(extra.content, "utf8");
    files.push({
      path: safePath,
      contentType: extra.contentType,
      sha256: sha256HexBuf(buf),
      bytes: buf.byteLength,
      contentBase64: buf.toString("base64"),
    });
  }

  const frameworks = Array.from(
    new Set([...options.profiles, ...controls.map((c) => c.framework)]),
  ).sort();

  const fileIndex = files.map(({ path, contentType, sha256, bytes }) => ({
    path,
    contentType,
    sha256,
    bytes,
  }));

  const canonicalBundleBody = JSON.stringify({
    companySlug: options.companySlug,
    repository: options.repository,
    scmProvider: options.scmProvider,
    commitSha: options.commitSha,
    treeSha: options.treeSha,
    capturedAt,
    frameworks,
    controls,
    files: fileIndex,
  });
  const bundleSha256 = sha256HexBuf(canonicalBundleBody);

  const manifest: EvidenceVaultManifest = {
    vaultVersion: "23sec.evidence-vault.v1",
    companySlug: options.companySlug,
    repository: options.repository,
    scmProvider: options.scmProvider,
    commitSha: options.commitSha,
    treeSha: options.treeSha,
    capturedAt,
    frameworks,
    controls,
    files: fileIndex,
    bundleSha256,
  };

  if (svgFilenames.length > 0) {
    const packetHtml = Buffer.from(renderAuditorPacketHtml(manifest, svgFilenames), "utf8");
    files.push({
      path: "auditor-packet.html",
      contentType: "text/html",
      sha256: sha256HexBuf(packetHtml),
      bytes: packetHtml.byteLength,
      contentBase64: packetHtml.toString("base64"),
    });
  }

  return { manifest, files };
}

/**
 * Crypto-seals an evidence vault payload using NIST FIPS 203 ML-KEM-768 + AES-256-GCM
 * (or AES-256-GCM with scrypt passphrase) so zero PII or raw screenshots ever appear
 * in plaintext inside Git branches, S3/R2/GCS buckets, or CI storage.
 */
export function sealEvidenceVault(
  payload: EvidenceVaultPayload,
  options: {
    publicKeyB64url?: string;
    passphrase?: string;
    allowUnencryptedLocal?: boolean;
  } = {},
): {
  envelope: SealedEvidenceVaultEnvelope;
  generatedKeyPair?: MlKem768EvidenceKeyPair;
} {
  const m = payload.manifest;
  const controlsPassed = m.controls.filter((c) => c.status === "pass").length;
  const controlsFailed = m.controls.filter((c) => c.status === "fail").length;
  const baseFields = {
    envelopeVersion: "23sec.sealed-vault.v1" as const,
    bundleSha256: m.bundleSha256,
    capturedAt: m.capturedAt,
    companySlug: m.companySlug,
    repository: m.repository,
    commitSha: m.commitSha,
    treeSha: m.treeSha,
    controlsEvaluated: m.controls.length,
    controlsPassed,
    controlsFailed,
    frameworks: m.frameworks,
  };

  const plaintext = Buffer.from(JSON.stringify(payload), "utf8");
  const aad = Buffer.from(m.bundleSha256, "utf8");

  if (options.passphrase && options.passphrase.trim().length > 0 && !options.publicKeyB64url) {
    const salt = randomBytes(16);
    const key = scryptSync(options.passphrase.trim(), salt, 32);
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      envelope: {
        ...baseFields,
        encryptionAlg: "AES-256-GCM-PBKDF2",
        kdfSaltB64url: toBase64Url(salt),
        ivB64url: toBase64Url(iv),
        authTagB64url: toBase64Url(authTag),
        ciphertextB64url: toBase64Url(ciphertext),
      },
    };
  }

  if (options.allowUnencryptedLocal && !options.publicKeyB64url) {
    return {
      envelope: {
        ...baseFields,
        encryptionAlg: "NONE",
        plaintextPayload: payload,
      },
    };
  }

  let publicKeyB64url = options.publicKeyB64url?.trim();
  let generatedKeyPair: MlKem768EvidenceKeyPair | undefined;
  if (!publicKeyB64url) {
    generatedKeyPair = generateEvidenceKeyPair();
    publicKeyB64url = generatedKeyPair.publicKeyB64url;
  }

  const pubBytes = fromBase64Url(publicKeyB64url);
  if (pubBytes.byteLength !== ml_kem768.lengths.publicKey) {
    throw new Error(
      `Invalid ML-KEM-768 evidence public key length (expected ${ml_kem768.lengths.publicKey} bytes, got ${pubBytes.byteLength}).`,
    );
  }
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(pubBytes);
  const aesKey = createHash("sha256").update(sharedSecret).update(aad).digest();
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", aesKey, iv);
  cipher.setAAD(aad);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    envelope: {
      ...baseFields,
      encryptionAlg: "ML-KEM-768-AES-256-GCM",
      kemCipherTextB64url: toBase64Url(cipherText),
      keyFingerprintSha256: sha256HexBuf(pubBytes),
      ivB64url: toBase64Url(iv),
      authTagB64url: toBase64Url(authTag),
      ciphertextB64url: toBase64Url(encrypted),
    },
    ...(generatedKeyPair ? { generatedKeyPair } : {}),
  };
}

/**
 * Decrypts and cryptographically verifies a sealed `.23sec-vault.enc` evidence bundle
 * offline for an auditor, proving every screenshot & raw API snapshot matches the
 * `expectedBundleSha256` signed into 23Security's ML-DSA-87 attestation.
 */
export function openEvidenceVault(
  envelope: SealedEvidenceVaultEnvelope,
  options: {
    secretKeyB64url?: string;
    passphrase?: string;
    expectedBundleSha256?: string;
  } = {},
): { valid: boolean; payload: EvidenceVaultPayload; errors: string[] } {
  const errors: string[] = [];
  if (options.expectedBundleSha256 && envelope.bundleSha256 !== options.expectedBundleSha256) {
    errors.push(
      `Evidence bundle SHA-256 mismatch (attestation expected ${options.expectedBundleSha256}, vault has ${envelope.bundleSha256}).`,
    );
  }

  let payload: EvidenceVaultPayload;
  const aad = Buffer.from(envelope.bundleSha256, "utf8");

  if (envelope.encryptionAlg === "NONE") {
    if (!envelope.plaintextPayload) {
      throw new Error("Unencrypted evidence envelope missing plaintextPayload.");
    }
    payload = envelope.plaintextPayload;
  } else if (envelope.encryptionAlg === "AES-256-GCM-PBKDF2") {
    if (!options.passphrase) {
      throw new Error("Evidence vault requires --evidence-passphrase to decrypt.");
    }
    const salt = fromBase64Url(envelope.kdfSaltB64url ?? "");
    const iv = fromBase64Url(envelope.ivB64url ?? "");
    const authTag = fromBase64Url(envelope.authTagB64url ?? "");
    const ciphertext = fromBase64Url(envelope.ciphertextB64url ?? "");
    const key = scryptSync(options.passphrase.trim(), salt, 32);
    const decipher = createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    payload = JSON.parse(plaintext.toString("utf8")) as EvidenceVaultPayload;
  } else {
    if (!options.secretKeyB64url) {
      throw new Error("Post-quantum ML-KEM-768 evidence vault requires --evidence-key to decrypt.");
    }
    const secretKey = fromBase64Url(options.secretKeyB64url.trim());
    const kemCt = fromBase64Url(envelope.kemCipherTextB64url ?? "");
    const sharedSecret = ml_kem768.decapsulate(kemCt, secretKey);
    const aesKey = createHash("sha256").update(sharedSecret).update(aad).digest();
    const iv = fromBase64Url(envelope.ivB64url ?? "");
    const authTag = fromBase64Url(envelope.authTagB64url ?? "");
    const ciphertext = fromBase64Url(envelope.ciphertextB64url ?? "");
    const decipher = createDecipheriv("aes-256-gcm", aesKey, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    payload = JSON.parse(plaintext.toString("utf8")) as EvidenceVaultPayload;
  }

  // Re-verify every file digest and canonical manifest bundleSha256
  const fileByPath = new Map(payload.files.map((f) => [f.path, f]));
  for (const entry of payload.manifest.files) {
    const file = fileByPath.get(entry.path);
    if (!file) {
      errors.push(`Missing evidence file "${entry.path}" declared in manifest.`);
      continue;
    }
    const actualBytes = Buffer.from(file.contentBase64, "base64");
    const actualHash = sha256HexBuf(actualBytes);
    if (actualHash !== entry.sha256) {
      errors.push(`Tampered evidence file "${entry.path}" (expected ${entry.sha256}, computed ${actualHash}).`);
    }
  }

  const canonicalCheck = sha256HexBuf(
    JSON.stringify({
      companySlug: payload.manifest.companySlug,
      repository: payload.manifest.repository,
      scmProvider: payload.manifest.scmProvider,
      commitSha: payload.manifest.commitSha,
      treeSha: payload.manifest.treeSha,
      capturedAt: payload.manifest.capturedAt,
      frameworks: payload.manifest.frameworks,
      controls: payload.manifest.controls,
      files: payload.manifest.files,
    }),
  );
  if (canonicalCheck !== envelope.bundleSha256 || canonicalCheck !== payload.manifest.bundleSha256) {
    errors.push(
      `Canonical evidence manifest digest mismatch (expected ${envelope.bundleSha256}, computed ${canonicalCheck}).`,
    );
  }

  return { valid: errors.length === 0, payload, errors };
}

export function buildSanitizedEvidenceVaultMetadata(
  envelope: SealedEvidenceVaultEnvelope,
  sinks: readonly EvidenceSinkKind[],
): SanitizedEvidenceVaultMetadataPayload {
  return {
    bundleSha256: envelope.bundleSha256,
    encryptionAlg: envelope.encryptionAlg,
    controlsEvaluated: envelope.controlsEvaluated,
    controlsPassed: envelope.controlsPassed,
    controlsFailed: envelope.controlsFailed,
    frameworks: envelope.frameworks.filter((f) => /^[a-z0-9-]{2,40}$/.test(f)).slice(0, 20),
    sinks: Array.from(new Set(sinks)),
    capturedAt: envelope.capturedAt,
  };
}
