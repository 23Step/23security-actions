#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { JwksDocument, SignedAttestationBundle, verifySignedAttestationBundle } from "../crypto.js";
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

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const bundleArg = args[0];
  const requirePqc = args.includes("--require-pqc");
  const jwksSource =
    getFlagValue(args, "--jwks") ?? "https://api.23security.io/.well-known/23sec-jwks.json";
  const verifyGitDir = getFlagValue(args, "--verify-git");
  const openingPath = getFlagValue(args, "--opening");
  const branch = getFlagValue(args, "--branch");
  const modelFilter = getFlagValue(args, "--model");

  if (!bundleArg || bundleArg === "--help" || bundleArg === "-h") {
    console.log(
      [
        "Usage: 23sec-verify <attestation.json> [options]",
        "",
        "Options:",
        "  --jwks <path-or-url>       JWKS endpoint or local JSON file (default: https://api.23security.io/.well-known/23sec-jwks.json)",
        "  --require-pqc              Reject legacy Ed25519 signatures (enforce NIST FIPS 204 ML-DSA-87)",
        "  --verify-git <repo-dir>    Verify Git commit/tree hash & zkTLS snapshot commitment against a local Git checkout",
        "  --opening <opening.json>   Private snapshot-opening JSON (blinder) for deterministic SHA-256 commitment verification",
        "  --branch <branch-name>     Verify attested commitSha is an ancestor of <branch-name> (e.g. main)",
        "  --model <score-id>         Verify only a specific bundle when attestation.json contains multiple models",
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

  if (verifyGitDir && !opening) {
    throw new Error("--verify-git requires --opening <snapshot-opening.json> containing the TLSNotary commitment blinder.");
  }

  const results = [];
  let allValid = true;

  for (const bundle of bundles) {
    const result = await verifySignedAttestationBundle(bundle, jwks, { requirePqc });
    let gitAudit = undefined;

    if (verifyGitDir && opening) {
      // If verifying a multi-model file with a single model's opening, match by scoreIdentifier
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
      checks: result.checks,
      ...(gitAudit ? { gitAudit } : {}),
      errors: result.errors,
    });
  }

  console.log(JSON.stringify(results.length === 1 ? results[0] : { valid: allValid, results }, null, 2));
  process.exit(allValid ? 0 : 1);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
