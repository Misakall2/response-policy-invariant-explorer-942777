/**
 * Automatic failure minimization (ddmin-style delta debugging).
 *
 * Given a failing sample, three independent axes are shrunk:
 *   1. config entries      — remove top-level HelmetOptions keys
 *   2. request differences — drop requests that are not needed to reproduce
 *   3. middleware ordering — remove extra chain members that are not needed
 *
 * Hard rules:
 *   - every reduced candidate is RE-EXECUTED through the real harness;
 *   - a reduction is accepted only if the SAME invariant set still fails
 *     (same invariant ids, same stage); otherwise it is reverted;
 *   - the failing core is therefore 1-minimal with respect to these moves,
 *     never a guess;
 *   - reduction is deterministic and needs no extra randomness.
 */
import { evaluateSample } from "./invariants.js";
import { runSample } from "./harness.js";
import type { Sample, Violation } from "./types.js";

export type FailureSignature = string[];

export function signatureOf(violations: Violation[]): FailureSignature {
  return [
    ...new Set(violations.map((v) => `${v.invariantId}@${v.stage}`)),
  ].sort();
}

async function failureSignature(
  sample: Sample,
  seed: number,
): Promise<FailureSignature | null> {
  const run = await runSample(sample, seed);
  if (run.buildError && sample.expectation !== "error-expected") {
    return null;
  }
  const evaluation = evaluateSample(sample, run.result);
  if (evaluation.violations.length === 0) return null;
  return signatureOf(evaluation.violations);
}

function cloneSample(sample: Sample): Sample {
  return structuredClone(sample);
}

/** ddmin over an array of removable items, driven by a predicate. */
async function ddmin<T>(
  items: T[],
  predicate: (kept: T[]) => Promise<boolean>,
): Promise<T[]> {
  let current = items.slice();
  let chunkSize = Math.max(1, Math.floor(current.length / 2));
  let guard = 0;
  while (current.length > 1 && guard++ < 64) {
    let reduced = false;
    for (let i = 0; i < current.length; i += chunkSize) {
      const candidate = current.filter(
        (_, idx) => idx < i || idx >= i + chunkSize,
      );
      if (candidate.length < current.length && (await predicate(candidate))) {
        current = candidate;
        reduced = true;
        chunkSize = Math.max(1, Math.floor(current.length / 2));
        break;
      }
    }
    if (!reduced) {
      if (chunkSize === 1) break;
      chunkSize = Math.max(1, Math.floor(chunkSize / 2));
    }
  }
  // Final single-element pass.
  for (let i = 0; i < current.length; i++) {
    const candidate = current.filter((_, idx) => idx !== i);
    if (candidate.length < current.length && (await predicate(candidate))) {
      current = candidate;
      i = Math.max(-1, i - 2);
    }
  }
  return current;
}

export type ShrinkResult = {
  original: Sample;
  reduced: Sample;
  originalSignature: FailureSignature;
  reducedSignature: FailureSignature;
  stable: boolean;
  removedConfigKeys: string[];
  removedRequests: string[];
  removedMiddlewares: string[];
  reExecutions: number;
};

export async function minimize(
  sample: Sample,
  seed: number,
): Promise<ShrinkResult | null> {
  const originalSignature = await failureSignature(sample, seed);
  if (!originalSignature) return null;

  let reExecutions = 1;
  const working = cloneSample(sample);
  const originalConfigKeys = Object.keys(sample.config);
  const originalRequestIds = sample.requests.map((r) => r.id);
  const originalMiddlewareIds = sample.middlewares.map(
    (m) => `${m.stage}:${m.name}`,
  );

  // Axis 1: config entries.
  const keptKeys = await ddmin(originalConfigKeys, async (keys) => {
    const candidate = cloneSample(working);
    candidate.config = Object.fromEntries(
      keys.map((k) => [k, working.config[k]]),
    );
    reExecutions++;
    const sig = await failureSignature(candidate, seed);
    if (sig && JSON.stringify(sig) === JSON.stringify(originalSignature)) {
      working.config = candidate.config;
      return true;
    }
    return false;
  });
  working.config = Object.fromEntries(
    keptKeys.map((k) => [k, sample.config[k]]),
  );

  // Axis 2: requests.
  const keptRequests = await ddmin(working.requests, async (requests) => {
    const candidate = cloneSample(working);
    candidate.requests = requests;
    reExecutions++;
    const sig = await failureSignature(candidate, seed);
    if (sig && JSON.stringify(sig) === JSON.stringify(originalSignature)) {
      working.requests = candidate.requests;
      return true;
    }
    return false;
  });
  working.requests = keptRequests;

  // Axis 3: extra middleware chain.
  const keptMiddlewares = await ddmin(working.middlewares, async (mws) => {
    const candidate = cloneSample(working);
    candidate.middlewares = mws;
    reExecutions++;
    const sig = await failureSignature(candidate, seed);
    if (sig && JSON.stringify(sig) === JSON.stringify(originalSignature)) {
      working.middlewares = candidate.middlewares;
      return true;
    }
    return false;
  });
  working.middlewares = keptMiddlewares;

  // Mandatory confirmation run: the reduced input must fail in the same way.
  const reducedSignature = await failureSignature(working, seed);
  reExecutions++;
  const stable =
    reducedSignature !== null &&
    JSON.stringify(reducedSignature) === JSON.stringify(originalSignature);

  const keptRequestIds = new Set(working.requests.map((r) => r.id));
  const keptMiddlewareIds = new Set(
    working.middlewares.map((m) => `${m.stage}:${m.name}`),
  );

  return {
    original: cloneSample(sample),
    reduced: working,
    originalSignature,
    reducedSignature: reducedSignature ?? [],
    stable,
    removedConfigKeys: originalConfigKeys.filter((k) => !(k in working.config)),
    removedRequests: originalRequestIds.filter((id) => !keptRequestIds.has(id)),
    removedMiddlewares: originalMiddlewareIds.filter(
      (id) => !keptMiddlewareIds.has(id),
    ),
    reExecutions,
  };
}
