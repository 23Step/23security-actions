import { readFileSync } from "node:fs";
import { join } from "node:path";
import { PROFILE_PACK_VERSION, TESTING_PROFILES, computePromptDigest } from "../src/profiles.js";

const dir = join(process.cwd(), "profiles", PROFILE_PACK_VERSION);
const index = JSON.parse(readFileSync(join(dir, "index.json"), "utf8")) as {
  count: number;
  profiles: Array<{ id: string; promptDigest: string }>;
};

if (index.count !== TESTING_PROFILES.length) {
  throw new Error(`Profile count mismatch: index has ${index.count}, source has ${TESTING_PROFILES.length}`);
}

for (const profile of TESTING_PROFILES) {
  const expectedDigest = computePromptDigest(profile);
  const fileJson = JSON.parse(readFileSync(join(dir, `${profile.id}.json`), "utf8")) as {
    promptDigest: string;
  };
  if (fileJson.promptDigest !== expectedDigest) {
    throw new Error(`Digest drift in profiles/${PROFILE_PACK_VERSION}/${profile.id}.json`);
  }
}

console.log(`Verified all ${TESTING_PROFILES.length} profiles match deterministic SHA-256 digests.`);
