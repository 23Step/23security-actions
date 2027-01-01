#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { JwksDocument, SignedAttestationBundle, verifySignedAttestationBundle } from "../crypto.js";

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

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const bundleArg = args[0];
  const jwksFlagIdx = args.indexOf("--jwks");
  const requirePqc = args.includes("--require-pqc");
  const jwksSource =
    jwksFlagIdx !== -1 && args[jwksFlagIdx + 1]
      ? args[jwksFlagIdx + 1]
      : "https://api.23security.io/.well-known/23sec-jwks.json";

  if (!bundleArg || bundleArg === "--help" || bundleArg === "-h") {
    console.log("Usage: 23sec-verify <attestation.json> [--jwks <path-or-url>] [--require-pqc]");
    process.exit(bundleArg ? 0 : 1);
  }

  const bundle = (await loadJson(bundleArg)) as SignedAttestationBundle;
  const jwks = (await loadJson(jwksSource)) as JwksDocument;
  const result = await verifySignedAttestationBundle(bundle, jwks, { requirePqc });

  console.log(
    JSON.stringify(
      {
        valid: result.valid,
        algorithm: result.algorithm,
        isPostQuantum: result.isPostQuantum,
        ...(result.legacyWarning ? { legacyWarning: result.legacyWarning } : {}),
        scoreIdentifier: bundle.payload?.scoreIdentifier,
        modelId: bundle.payload?.modelId,
        score: bundle.payload?.score,
        grade: bundle.payload?.grade,
        companySlug: bundle.payload?.companySlug,
        commitSha: bundle.payload?.commitSha,
        checks: result.checks,
        errors: result.errors,
      },
      null,
      2,
    ),
  );

  process.exit(result.valid ? 0 : 1);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
