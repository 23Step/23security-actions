import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  ACTION_VERSION,
  TESTING_PROFILES,
  computePromptDigest,
  renderProfileMarkdown,
} from "../src/profiles.js";

const outDir = join(process.cwd(), "profiles", ACTION_VERSION);
mkdirSync(outDir, { recursive: true });

const indexEntries = TESTING_PROFILES.map((profile) => {
  const promptDigest = computePromptDigest(profile);
  const jsonPayload = {
    ...profile,
    promptDigest,
  };
  writeFileSync(join(outDir, `${profile.id}.json`), `${JSON.stringify(jsonPayload, null, 2)}\n`, "utf8");
  writeFileSync(join(outDir, `${profile.id}.md`), renderProfileMarkdown(profile), "utf8");
  return {
    id: profile.id,
    name: profile.name,
    category: profile.category,
    version: profile.version,
    focusArea: profile.focusArea,
    rigorWeight: profile.rigorWeight,
    runnerCapabilities: profile.runnerCapabilities,
    promptDigest,
    githubPromptPath: profile.githubPromptPath,
  };
});

writeFileSync(
  join(outDir, "index.json"),
  `${JSON.stringify({ actionVersion: ACTION_VERSION, count: indexEntries.length, profiles: indexEntries }, null, 2)}\n`,
  "utf8",
);

console.log(`Generated ${indexEntries.length} open-source testing profiles in profiles/${ACTION_VERSION}/`);
