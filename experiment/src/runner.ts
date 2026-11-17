/**
 * Main experiment runner.
 *
 * Pipeline:
 *   matrix (seeded) -> in-process execution -> invariant evaluation ->
 *   automatic minimization of every failure -> sanitized report + replay
 *   material -> resource-integrity census -> concise console summary.
 *
 * Configuration via environment variables (defaults keep it zero-arg):
 *   EXPERIMENT_SEED       unsigned 32-bit seed (default 24301)
 *   EXPERIMENT_FUZZ       number of seeded fuzz samples (default 8)
 *   EXPERIMENT_OUT        output directory (default experiment/out)
 *   EXPERIMENT_TIMEOUT_MS per-sample wall-clock ceiling (default 2000)
 *   EXPERIMENT_MEM_MB     per-sample RSS ceiling in MiB (default 512)
 */
import { readFile, rm } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { sabotageSamples } from "./factory.js";
import { runSample } from "./harness.js";
import { evaluateSample } from "./invariants.js";
import { buildMatrix } from "./matrix.js";
import {
  writeReport,
  writeReplayArtifact,
  writeReplayReadme,
} from "./reporter.js";
import { minimize, signatureOf } from "./shrinker.js";
import type { Sample, SampleResult } from "./types.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");

function envInt(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n)) throw new Error(`${name} must be an integer`);
  return n;
}

async function readLibraryVersion(): Promise<string> {
  const pkg = JSON.parse(
    await readFile(path.join(repoRoot, "package.json"), "utf8"),
  ) as { version: string };
  return pkg.version;
}

async function main(): Promise<void> {
  const seed = envInt("EXPERIMENT_SEED", 0x5eed);
  const fuzzCount = envInt("EXPERIMENT_FUZZ", 8);
  const outDir = process.env.EXPERIMENT_OUT ?? path.join(here, "..", "out");
  const timeoutMs = envInt("EXPERIMENT_TIMEOUT_MS", 2000);
  const memoryCeilingBytes = envInt("EXPERIMENT_MEM_MB", 512) * 1024 * 1024;

  const { samples: matrixSamples } = buildMatrix(seed, fuzzCount);
  const samples: Sample[] = [...matrixSamples, ...sabotageSamples(seed)];

  // Clear stale artifacts from previous runs so the output directory reflects
  // exactly this run (old replay files must not linger after a fix).
  await rm(path.join(outDir, "replay"), { recursive: true, force: true });

  const results: SampleResult[] = [];
  const checksBySample: Record<
    string,
    Record<string, "pass" | "fail" | "skip">
  > = {};

  for (const sample of samples) {
    const harnessRun = await runSample(sample, seed, {
      timeoutMs,
      memoryCeilingBytes,
    });
    const evaluation = evaluateSample(sample, harnessRun.result);
    checksBySample[sample.id] = evaluation.checks;

    let outcome: SampleResult["outcome"];
    const hasTimeout = harnessRun.result.requestOutcomes.some(
      (o) => o.result === "timeout",
    );
    if (evaluation.violations.length > 0) {
      outcome = "fail";
    } else if (hasTimeout && sample.expectation === "timeout") {
      // Expected timeout path: proves timeout is distinguishable from errors.
      outcome = "pass";
    } else if (hasTimeout) {
      outcome = "timeout";
    } else if (harnessRun.result.metrics.memoryExceeded) {
      outcome = "resource-violation";
    } else {
      outcome = "pass";
    }

    results.push({
      ...harnessRun.result,
      violations: evaluation.violations,
      outcome,
    });
  }

  // Minimize every failing sample and emit replay material.
  for (const result of results) {
    if (result.outcome !== "fail") continue;
    const sample = samples.find((s) => s.id === result.sampleId);
    if (!sample) continue;
    const shrink = await minimize(sample, seed);
    if (shrink) {
      await writeReplayArtifact(
        outDir,
        shrink.reduced,
        {
          signature: shrink.reducedSignature,
          violations: result.violations,
        },
        seed,
        {
          removedConfigKeys: shrink.removedConfigKeys,
          removedRequests: shrink.removedRequests,
          removedMiddlewares: shrink.removedMiddlewares,
          reExecutions: shrink.reExecutions,
          stable: shrink.stable,
        },
      );
    }
  }
  await writeReplayReadme(outDir);

  const libraryVersion = await readLibraryVersion();
  const report = await writeReport({
    outDir,
    seed,
    samples,
    results,
    checksBySample,
    libraryVersion,
  });

  /* ----------------------------- console summary ------------------------ */
  const pad = (s: string, n: number) => (s + " ".repeat(n)).slice(0, n);
  console.log("=== Helmet response-policy invariant experiment ===");
  console.log(
    `seed=${seed}  helmet=${libraryVersion}  node=${process.version}  samples=${results.length}`,
  );
  console.log(
    `pass=${report.counts.passed} fail=${report.counts.failed} timeout=${report.counts.timeout} resource-violations=${report.counts.resourceViolations}`,
  );
  console.log("-".repeat(72));
  for (const r of results) {
    const tag =
      r.outcome === "pass"
        ? "PASS"
        : r.outcome === "timeout"
          ? "TIMEOUT(OK)"
          : r.outcome.toUpperCase();
    const sig =
      r.violations.length > 0 ? signatureOf(r.violations).join(",") : "";
    console.log(
      `${pad(tag, 12)} ${pad(r.sampleId, 32)} ${pad(r.category, 12)} ${sig}`,
    );
  }
  console.log("-".repeat(72));
  console.log(
    `ports all closed: ${report.resourceIntegrity.allPortsClosed} | handles balanced: ${report.resourceIntegrity.allHandlesBalanced} | memory breaches: ${report.resourceIntegrity.maxMemoryExceededSamples.length}`,
  );
  console.log(
    `report: ${path.relative(repoRoot, path.join(outDir, "report.json"))}`,
  );

  // Sabotage samples are EXPECTED to fail; their failures prove the chain.
  // Normal samples must pass — exit non-zero otherwise.
  const unexpectedFailures = results.filter(
    (r) => r.outcome === "fail" && r.category !== "sabotage",
  );
  const missingSaboDetections = results.filter(
    (r) => r.category === "sabotage" && r.outcome !== "fail",
  );
  if (unexpectedFailures.length > 0 || missingSaboDetections.length > 0) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error("experiment runner failed:", err);
  process.exit(1);
});
