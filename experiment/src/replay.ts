/**
 * Replay loader: re-executes a sanitized replay artifact and asserts the
 * recorded failure signature reproduces. Exit code is non-zero on mismatch.
 *
 * Usage: tsx experiment/src/replay.ts <artifact.json>
 */
import { readFile } from "node:fs/promises";
import { evaluateSample } from "./invariants.js";
import { runSample } from "./harness.js";
import { signatureOf } from "./shrinker.js";
import type { ReplayArtifact } from "./reporter.js";

async function main(): Promise<void> {
  const file = process.argv[2];
  if (!file) {
    console.error("usage: replay.ts <artifact.json>");
    process.exit(2);
  }
  const artifact = JSON.parse(await readFile(file, "utf8")) as ReplayArtifact;
  // Defensive: rebuild a stable request id if an imported artifact lacks one,
  // so dynamic directives and response correlation still work.
  artifact.sample.requests.forEach((req, i) => {
    if (!req.id) req.id = `${artifact.sample.id}-req${i}`;
  });
  const run = await runSample(artifact.sample, artifact.seed);
  const evaluation = evaluateSample(artifact.sample, run.result);
  const actualSignature = signatureOf(evaluation.violations);
  const expected = artifact.failure.signature.slice().sort();

  console.log(`sample:   ${artifact.sample.id}`);
  console.log(`seed:     ${artifact.seed}`);
  console.log(`expected: ${JSON.stringify(expected)}`);
  console.log(`actual:   ${JSON.stringify(actualSignature)}`);

  const matches = JSON.stringify(actualSignature) === JSON.stringify(expected);
  if (!matches) {
    console.error("REPLAY MISMATCH: failure signature did not reproduce");
    process.exit(1);
  }
  console.log("replay stable: recorded failure reproduced");
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
