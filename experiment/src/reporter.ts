/**
 * Machine-readable reporting and importable replay material.
 *
 * Outputs (all sanitized, all deterministic for a given seed):
 *   report.json         — full run report incl. seed, versions, check tally,
 *                         violations with precise expected/actual diffs
 *   replay/<id>.json    — minimal replay sample for each failing input
 *   replay/README.md    — how to import and re-run a replay sample
 */
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { INVARIANTS } from "./contract.js";
import { redactJson, redactRequestSpec } from "./redact.js";
import type { Sample, SampleResult, Violation } from "./types.js";

export type ReportEnvelope = {
  schemaVersion: 1;
  generatedAt: string;
  seed: number;
  tool: {
    name: string;
    version: string;
  };
  target: {
    library: string;
    version: string;
    source: string;
    upstreamCommit: string;
    runtime: string;
    platform: string;
  };
  counts: {
    samples: number;
    passed: number;
    failed: number;
    timeout: number;
    resourceViolations: number;
    violationsByInvariant: Record<string, number>;
    checksByStatus: Record<string, number>;
  };
  invariantCatalog: typeof INVARIANTS;
  samples: Array<{
    sampleId: string;
    category: string;
    outcome: SampleResult["outcome"];
    checks: Record<string, "pass" | "fail" | "skip">;
    violations: Violation[];
    metrics: SampleResult["metrics"];
  }>;
  resourceIntegrity: {
    allPortsClosed: boolean;
    allHandlesBalanced: boolean;
    maxMemoryExceededSamples: string[];
  };
  knownLimitations: string[];
};

export type ReplayArtifact = {
  schemaVersion: 1;
  seed: number;
  sample: Sample;
  failure: {
    signature: string[];
    violations: Violation[];
  };
  reduction?: {
    removedConfigKeys: string[];
    removedRequests: string[];
    removedMiddlewares: string[];
    reExecutions: number;
    stable: boolean;
  };
};

function sanitizeSample(sample: Sample): Sample {
  return {
    ...sample,
    config: redactJson(sample.config),
    requests: sample.requests.map(redactRequestSpec) as Sample["requests"],
  };
}

export async function writeReport(args: {
  outDir: string;
  seed: number;
  samples: Sample[];
  results: SampleResult[];
  checksBySample: Record<string, Record<string, "pass" | "fail" | "skip">>;
  libraryVersion: string;
}): Promise<ReportEnvelope> {
  const violationsByInvariant: Record<string, number> = {};
  const checksByStatus: Record<"pass" | "fail" | "skip", number> = {
    pass: 0,
    fail: 0,
    skip: 0,
  };
  const maxMemoryExceeded: string[] = [];
  let allPortsClosed = true;
  let allHandlesBalanced = true;

  for (const result of args.results) {
    for (const violation of result.violations) {
      violationsByInvariant[violation.invariantId] =
        (violationsByInvariant[violation.invariantId] ?? 0) + 1;
    }
    for (const status of Object.values(
      args.checksBySample[result.sampleId] ?? {},
    )) {
      checksByStatus[status]++;
    }
    if (result.metrics.portLeftOpen) allPortsClosed = false;
    if (result.metrics.handlesAfter > result.metrics.handlesBefore) {
      allHandlesBalanced = false;
    }
    if (result.metrics.memoryExceeded) maxMemoryExceeded.push(result.sampleId);
  }

  const envelope: ReportEnvelope = {
    schemaVersion: 1,
    generatedAt: new Date(0).toISOString(), // fixed clock for reproducibility
    seed: args.seed,
    tool: { name: "response-policy-invariant-explorer", version: "1.0.0" },
    target: {
      library: "helmet",
      version: args.libraryVersion,
      source: "vendored upstream source (in-process import, no network access)",
      upstreamCommit: "e91d88f6586656531df99816a2e26441feab0e45",
      runtime: process.version,
      platform: `${process.platform}/${process.arch}`,
    },
    counts: {
      samples: args.results.length,
      passed: args.results.filter((r) => r.outcome === "pass").length,
      failed: args.results.filter((r) => r.outcome === "fail").length,
      timeout: args.results.filter((r) => r.outcome === "timeout").length,
      resourceViolations: args.results.filter(
        (r) => r.outcome === "resource-violation",
      ).length,
      violationsByInvariant,
      checksByStatus,
    },
    invariantCatalog: redactJson(INVARIANTS),
    samples: args.results.map((r) => ({
      sampleId: r.sampleId,
      category: r.category,
      outcome: r.outcome,
      checks: args.checksBySample[r.sampleId] ?? {},
      violations: redactJson(r.violations),
      metrics: r.metrics,
    })),
    resourceIntegrity: {
      allPortsClosed,
      allHandlesBalanced,
      maxMemoryExceededSamples: maxMemoryExceeded,
    },
    knownLimitations: [
      "project-setups packaging tests are excluded: native node-zopfli and a Visual Studio C++ toolchain are unavailable on this Windows machine; runtime middleware behavior is unaffected",
      "Fuzzing draws only from documented public option domains; it is not a grammar fuzzer for arbitrary header bytes",
      "Dynamic directive functions are represented in serialized artifacts by the marker __FN__ and reconstructed from the seed by experiment/src/factory.ts",
    ],
  };

  await mkdir(args.outDir, { recursive: true });
  await writeFile(
    path.join(args.outDir, "report.json"),
    JSON.stringify(envelope, null, 2) + "\n",
    "utf8",
  );
  return envelope;
}

export async function writeReplayArtifact(
  outDir: string,
  sample: Sample,
  failure: {
    signature: string[];
    violations: Violation[];
  },
  seed: number,
  reduction?: ReplayArtifact["reduction"],
): Promise<string> {
  const dir = path.join(outDir, "replay");
  await mkdir(dir, { recursive: true });
  const artifact: ReplayArtifact = {
    schemaVersion: 1,
    seed,
    sample: sanitizeSample(sample),
    failure: redactJson(failure),
    reduction,
  };
  const file = path.join(dir, `${sample.id}.json`);
  await writeFile(file, JSON.stringify(artifact, null, 2) + "\n", "utf8");
  return file;
}

export async function writeReplayReadme(outDir: string): Promise<void> {
  const text = `# Replay artifacts

Each JSON file in this directory is a self-contained, sanitized minimal replay
of one failing sample.

Re-run it with:

\`\`\`
node node_modules/tsx/dist/cli.mjs experiment/src/replay.ts replay/<sample-id>.json
\`\`\`

The replay loader:
1. rebuilds the exact middleware chain from the serialized sample and seed
   (dynamic directive markers \`__FN__\` are reconstructed deterministically);
2. re-executes the requests in-process;
3. re-evaluates every invariant;
4. exits non-zero unless the recorded failure signature reproduces.

Sensitive/random material is redacted in the artifact; structural equality
(e.g. nonce distinctness) remains verifiable through stable placeholders.
`;
  await writeFile(path.join(outDir, "replay", "README.md"), text, "utf8");
}
