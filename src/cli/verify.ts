#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { JwksDocument, SignedAttestationBundle, verifySignedAttestationBundle } from "../crypto.js";
import {
  type MlKem768EvidenceKeyPair,
  type SealedEvidenceVaultEnvelope,
  generateEvidenceKeyPair,
  openEvidenceVault,
} from "../evidence.js";
import {
  type SnapshotCommitmentOpening,
  verifyGitRepositoryAgainstOpening,
} from "../git-snapshot.js";

async function loadJson(source: string): Promise<unknown> {
  if (source.startsWith("https://") || source.startsWith("http://")) {
    const res = await fetch(source);
    if (!res.ok) {
      throw new Error(`Failed to fetch ${source}: HTTP ${res.status}`);
    }
    return res.json();
  }
  return JSON.parse(readFileSync(source, "utf8"));
}

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1]!.startsWith("--")) {
    return args[idx + 1];
  }
  return undefined;
}

function extractBundles(raw: unknown): SignedAttestationBundle[] {
  if (raw && typeof raw === "object" && Array.isArray((raw as { bundles?: unknown }).bundles)) {
    return (raw as { bundles: SignedAttestationBundle[] }).bundles;
  }
  return [raw as SignedAttestationBundle];
}

function resolveSecretKeyInput(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (existsSync(trimmed)) {
    const parsed = JSON.parse(readFileSync(trimmed, "utf8")) as Partial<MlKem768EvidenceKeyPair>;
    if (typeof parsed.secretKeyB64url === "string" && parsed.secretKeyB64url.length > 0) {
      return parsed.secretKeyB64url;
    }
    throw new Error(`Evidence key file "${trimmed}" does not contain a valid secretKeyB64url field.`);
  }
  return trimmed;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const firstArg = args[0];

  if (firstArg === "keygen-evidence") {
    const outPath = getFlagValue(args, "--out");
    const kp = generateEvidenceKeyPair();
    if (outPath) {
      mkdirSync(dirname(outPath), { recursive: true });
      writeFileSync(outPath, `${JSON.stringify(kp, null, 2)}\n`, { mode: 0o600 });
      console.log(
        JSON.stringify(
          {
            savedTo: outPath,
            alg: kp.alg,
            keyFingerprintSha256: kp.keyFingerprintSha256,
            publicKeyB64url: kp.publicKeyB64url,
            hint: "Set SEC23_EVIDENCE_PUBLIC_KEY in CI secrets/vars to publicKeyB64url and keep the saved JWK offline for auditors.",
          },
          null,
          2,
        ),
      );
    } else {
      console.log(JSON.stringify(kp, null, 2));
    }
    process.exit(0);
  }

  const bundleArg = firstArg;
  const requirePqc = args.includes("--require-pqc");
  const jwksSource =
    getFlagValue(args, "--jwks") ?? "https://api.23security.io/.well-known/23sec-jwks.json";
  const verifyGitDir = getFlagValue(args, "--verify-git");
  const openingPath = getFlagValue(args, "--opening");
  const transcriptPath = getFlagValue(args, "--transcript");
  const branch = getFlagValue(args, "--branch");
  const modelFilter = getFlagValue(args, "--model");
  const openEvidencePath = getFlagValue(args, "--open-evidence");
  const evidenceKeyArg = getFlagValue(args, "--evidence-key");
  const evidencePassphrase = getFlagValue(args, "--evidence-passphrase");
  const outDir = getFlagValue(args, "--out-dir");

  if (!bundleArg || bundleArg === "--help" || bundleArg === "-h") {
    console.log(
      [
        "Usage:",
        "  23sec-verify <attestation.json> [options]",
        "  23sec-verify keygen-evidence [--out ./evidence-key.jwk]",
        "",
        "Options:",
        "  --jwks <path-or-url>          JWKS endpoint or local JSON file (default: https://api.23security.io/.well-known/23sec-jwks.json)",
        "  --require-pqc                 Reject legacy Ed25519 signatures (enforce NIST FIPS 204 ML-DSA-87)",
        "  --verify-git <repo-dir>       Verify Git commit/tree hash & zkTLS snapshot commitment against a local Git checkout",
        "  --opening <opening.json>      Private snapshot-opening JSON (blinder) for deterministic commitment verification",
        "  --transcript <transcript.txt> Private sandbox-transcript.txt when verifying a sandboxed run opening",
        "  --branch <branch-name>        Verify attested commitSha is an ancestor of <branch-name> (e.g. main)",
        "  --model <score-id>            Verify only a specific bundle when attestation.json contains multiple models",
        "  --open-evidence <vault.enc>   Decrypt & cryptographically verify a sealed SOC 2 / ISO 27001 evidence vault against the attestation",
        "  --evidence-key <jwk-or-b64>   ML-KEM-768 private key file (.jwk) or base64url string for --open-evidence",
        "  --evidence-passphrase <pass>  Passphrase for AES-256-GCM-PBKDF2 sealed evidence vaults",
        "  --out-dir <dir>               Directory to write decrypted auditor screenshots & HTML packet",
      ].join("\n"),
    );
    process.exit(bundleArg ? 0 : 1);
  }

  const rawBundleDoc = await loadJson(bundleArg);
  let bundles = extractBundles(rawBundleDoc);
  if (modelFilter) {
    bundles = bundles.filter(
      (b) => b.payload?.scoreIdentifier === modelFilter || b.payload?.modelId === modelFilter,
    );
    if (bundles.length === 0) {
      throw new Error(`No bundle matching --model "${modelFilter}" found in ${bundleArg}.`);
    }
  }

  const jwks = (await loadJson(jwksSource)) as JwksDocument;
  const opening = openingPath
    ? ((await loadJson(openingPath)) as SnapshotCommitmentOpening)
    : undefined;
  const sandboxTranscriptBody = transcriptPath ? readFileSync(transcriptPath, "utf8") : undefined;

  if (verifyGitDir && !opening) {
    throw new Error("--verify-git requires --opening <snapshot-opening.json> containing the TLSNotary commitment blinder.");
  }

  const results = [];
  let allValid = true;
  let evidenceAudit: Record<string, unknown> | undefined;

  for (const bundle of bundles) {
    const result = await verifySignedAttestationBundle(bundle, jwks, { requirePqc });
    let gitAudit = undefined;

    if (verifyGitDir && opening) {
      if (bundles.length === 1 || opening.scoreIdentifier === bundle.payload.scoreIdentifier) {
        const gitMeta = bundle.payload.git;
        if (!gitMeta) {
          allValid = false;
          gitAudit = {
            valid: false,
            errors: ["Bundle does not contain a zkTLS Git hash lock (`payload.git`)."],
          };
        } else {
          gitAudit = verifyGitRepositoryAgainstOpening({
            repoDir: verifyGitDir,
            commitSha: gitMeta.commitSha,
            treeSha: gitMeta.treeSha,
            expectedSnapshotCommitment: gitMeta.snapshotCommitment,
            expectedSnapshotByteLength: gitMeta.snapshotByteLength,
            opening,
            branch,
            sandboxTranscriptBody,
          });
          if (!gitAudit.valid) {
            allValid = false;
          }
        }
      }
    }

    if (!result.valid) {
      allValid = false;
    }

    results.push({
      valid: result.valid && (gitAudit ? gitAudit.valid : true),
      algorithm: result.algorithm,
      attestationMode: result.attestationMode,
      isPostQuantum: result.isPostQuantum,
      ...(result.legacyWarning ? { legacyWarning: result.legacyWarning } : {}),
      scoreIdentifier: bundle.payload?.scoreIdentifier,
      modelId: bundle.payload?.modelId,
      score: bundle.payload?.score,
      grade: bundle.payload?.grade,
      companySlug: bundle.payload?.companySlug,
      repository: bundle.payload?.repository ?? bundle.payload?.git?.repository,
      commitSha: bundle.payload?.commitSha,
      treeSha: bundle.payload?.git?.treeSha,
      inputTokens: bundle.payload?.tokenUsage?.inputTokens,
      ...(bundle.payload?.sandbox ? { sandbox: bundle.payload.sandbox } : {}),
      ...(bundle.payload?.evidenceVault ? { evidenceVault: bundle.payload.evidenceVault } : {}),
      checks: result.checks,
      ...(gitAudit ? { gitAudit } : {}),
      errors: result.errors,
    });
  }

  if (openEvidencePath) {
    const sealedVault = (await loadJson(openEvidencePath)) as SealedEvidenceVaultEnvelope;
    const expectedBundleSha256 = bundles[0]?.payload?.evidenceVault?.bundleSha256;
    const opened = openEvidenceVault(sealedVault, {
      secretKeyB64url: resolveSecretKeyInput(evidenceKeyArg),
      passphrase: evidencePassphrase,
      expectedBundleSha256,
    });
    if (!opened.valid) {
      allValid = false;
    }
    const writtenFiles: string[] = [];
    if (outDir && opened.valid) {
      mkdirSync(outDir, { recursive: true });
      writeFileSync(
        join(outDir, "evidence-manifest.json"),
        `${JSON.stringify(opened.payload.manifest, null, 2)}\n`,
        "utf8",
      );
      writtenFiles.push(join(outDir, "evidence-manifest.json"));
      for (const file of opened.payload.files) {
        const dest = join(outDir, file.path);
        mkdirSync(dirname(dest), { recursive: true });
        writeFileSync(dest, Buffer.from(file.contentBase64, "base64"));
        writtenFiles.push(dest);
      }
    }
    evidenceAudit = {
      valid: opened.valid,
      encryptionAlg: sealedVault.encryptionAlg,
      bundleSha256: sealedVault.bundleSha256,
      matchedAttestationDigest: Boolean(expectedBundleSha256 && expectedBundleSha256 === sealedVault.bundleSha256),
      controlsEvaluated: opened.payload.manifest.controls.length,
      filesVerified: opened.payload.manifest.files.length,
      ...(writtenFiles.length > 0 ? { extractedTo: outDir, writtenFiles } : {}),
      errors: opened.errors,
    };
  }

  const output =
    results.length === 1 && !evidenceAudit
      ? results[0]
      : { valid: allValid, results, ...(evidenceAudit ? { evidenceAudit } : {}) };
  console.log(JSON.stringify(output, null, 2));
  process.exit(allValid ? 0 : 1);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
