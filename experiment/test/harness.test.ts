import { test } from "node:test";
import assert from "node:assert/strict";
import { runSample } from "../src/harness.js";
import { evaluateSample } from "../src/invariants.js";
import type { Sample } from "../src/types.js";

const SEED = 24301;

/** Fetch the single/primary request outcome, failing loudly if absent. */
function firstOutcome(run: Awaited<ReturnType<typeof runSample>>) {
  const outcome = run.result.requestOutcomes[0];
  if (!outcome) throw new Error("expected at least one request outcome");
  return outcome;
}

function baseSample(overrides: Partial<Sample>): Sample {
  return {
    id: overrides.id ?? "unit-sample",
    category: overrides.category ?? "custom",
    config: overrides.config ?? {},
    requests: overrides.requests ?? [
      { id: "r0", method: "GET", path: "/", headers: {} },
      { id: "r1", method: "POST", path: "/a", headers: {} },
    ],
    middlewares: overrides.middlewares ?? [],
    expectation: overrides.expectation ?? "normal",
    timeoutMs: overrides.timeoutMs,
    expectedErrorFragment: overrides.expectedErrorFragment,
    notes: overrides.notes,
  };
}

test("real loopback request returns the headers Helmet actually set", async () => {
  const run = await runSample(baseSample({ id: "real-headers" }), SEED);
  assert.equal(run.buildError, undefined);
  const outcome = run.result.requestOutcomes.find((o) => o.requestId === "r0");
  if (!outcome) throw new Error("missing outcome r0");
  assert.equal(outcome.result, "completed");
  assert.equal(outcome.status, 200);
  // Observed on the wire (rawHeaders), not from a config object.
  assert.equal(outcome.wireHeaders["x-frame-options"]?.[0], "SAMEORIGIN");
  assert.equal(outcome.wireHeaders["x-content-type-options"]?.[0], "nosniff");
});

test("interleaved requests keep distinct dynamic nonces and never leak", async () => {
  const sample = baseSample({
    id: "isolation",
    category: "dynamic",
    config: {
      contentSecurityPolicy: {
        directives: { "script-src": ["'self'", "__FN__"] },
      },
    },
    requests: [
      { id: "iso-0", method: "GET", path: "/", headers: {} },
      { id: "iso-1", method: "GET", path: "/", headers: {} },
      { id: "iso-2", method: "GET", path: "/", headers: {} },
    ],
  });
  const run = await runSample(sample, SEED);
  const nonces = run.result.requestOutcomes.map((o) => {
    const csp = o.wireHeaders["content-security-policy"]?.[0] ?? "";
    return /'nonce-([a-f0-9]+)'/.exec(csp)?.[1];
  });
  assert.equal(nonces.length, 3);
  assert.equal(new Set(nonces).size, 3, "each request must get a unique nonce");
  assert.ok(nonces.every(Boolean));

  const evaluation = evaluateSample(sample, run.result);
  assert.equal(evaluation.violations.length, 0);
});

test("same request id reproduces the same nonce across runs (seeded)", async () => {
  const sample = baseSample({
    id: "replay-nonce",
    category: "dynamic",
    config: {
      contentSecurityPolicy: {
        directives: { "script-src": ["'self'", "__FN__"] },
      },
    },
    requests: [{ id: "stable-id", method: "GET", path: "/", headers: {} }],
  });
  const a = await runSample(sample, SEED);
  const b = await runSample(sample, SEED);
  const nonce = (run: Awaited<ReturnType<typeof runSample>>): string => {
    const csp =
      run.result.requestOutcomes[0]?.wireHeaders[
        "content-security-policy"
      ]?.[0];
    const match = csp ? /'nonce-([a-f0-9]+)'/.exec(csp) : null;
    if (!match || match[1] === undefined) {
      throw new Error("expected a nonce in the CSP header");
    }
    return match[1];
  };
  assert.equal(nonce(a), nonce(b));
});

test("shared config object is not mutated across the run (LC-07)", async () => {
  const sample = baseSample({
    id: "no-mutation",
    config: { xFrameOptions: { action: "deny" } },
  });
  const run = await runSample(sample, SEED);
  assert.equal(run.result.configMutated, false);
  assert.equal(run.result.configBefore, run.result.configAfter);
  assert.deepEqual(sample.config, { xFrameOptions: { action: "deny" } });
});

test("timeout and thrown error are reported as distinct outcomes", async () => {
  const hanging = baseSample({
    id: "hang",
    middlewares: [{ stage: "pre", name: "hang-forever", order: 0 }],
    expectation: "timeout",
    timeoutMs: 80,
    requests: [{ id: "h0", method: "GET", path: "/", headers: {} }],
  });
  const hung = await runSample(hanging, SEED);
  const hungOutcome = firstOutcome(hung);
  assert.equal(hungOutcome.result, "timeout");
  assert.match(hungOutcome.error ?? "", /timeout/);

  const throwing = baseSample({
    id: "throw",
    middlewares: [{ stage: "post", name: "throw-error", order: 0 }],
    requests: [{ id: "t0", method: "GET", path: "/", headers: {} }],
  });
  const errored = await runSample(throwing, SEED);
  const errorOutcome = firstOutcome(errored);
  assert.equal(errorOutcome.result, "error");
  assert.equal(errorOutcome.status, 500);
  assert.doesNotMatch(errorOutcome.error ?? "", /timeout/);
});

test("teardown leaves no listening port and balances active handles", async () => {
  const run = await runSample(
    baseSample({
      id: "teardown",
      requests: [
        { id: "d0", method: "GET", path: "/", headers: {} },
        { id: "d1", method: "GET", path: "/", headers: {} },
      ],
    }),
    SEED,
  );
  assert.equal(run.result.metrics.portLeftOpen, false);
  assert.ok(
    run.result.metrics.handlesAfter <= run.result.metrics.handlesBefore,
  );
  assert.equal(run.result.metrics.pendingTimersAfterTeardown, 0);
});

test("a response is tied to its own request id and cannot be cross-attributed", async () => {
  const sample = baseSample({
    id: "correlation",
    requests: [
      { id: "corr-a", method: "GET", path: "/a", headers: {} },
      { id: "corr-b", method: "POST", path: "/b", headers: {} },
    ],
  });
  const run = await runSample(sample, SEED);
  for (const outcome of run.result.requestOutcomes) {
    assert.equal(
      outcome.wireHeaders["x-experiment-request-id"]?.[0],
      outcome.requestId,
    );
    assert.equal(outcome.result, "completed");
  }
});

test("build error is captured at construction and produces no requests", async () => {
  const sample = baseSample({
    id: "build-fail",
    config: { strictTransportSecurity: { maxAge: -1 } },
    expectation: "error-expected",
    expectedErrorFragment: "not a valid value for maxAge",
    requests: [{ id: "b0", method: "GET", path: "/", headers: {} }],
  });
  const run = await runSample(sample, SEED);
  assert.ok(run.buildError?.includes("not a valid value for maxAge"));
  assert.equal(run.result.requestOutcomes.length, 0);
  const evaluation = evaluateSample(sample, run.result);
  assert.equal(evaluation.checks["LC-06"], "pass");
});

test("duplicate header fields are captured as arrays, not collapsed", async () => {
  const sample = baseSample({
    id: "dups",
    middlewares: [{ stage: "post", name: "sabotage-duplicate-hsts", order: 0 }],
    requests: [{ id: "dup0", method: "GET", path: "/", headers: {} }],
  });
  const run = await runSample(sample, SEED);
  const hsts = firstOutcome(run).wireHeaders["strict-transport-security"];
  assert.ok(Array.isArray(hsts) && hsts.length === 2);
});

test("x-powered-by is removed at the library boundary when enabled", async () => {
  const run = await runSample(
    baseSample({
      id: "powered",
      requests: [{ id: "p0", method: "GET", path: "/", headers: {} }],
    }),
    SEED,
  );
  const lib = firstOutcome(run).stages.find((s) => s.stage === "library");
  if (!lib) throw new Error("expected a library checkpoint");
  assert.equal(lib.headers["x-powered-by"], undefined);
});

test("an unrealistically low RSS ceiling is reported as a resource violation", async () => {
  const run = await runSample(
    baseSample({
      id: "mem-ceiling",
      requests: [{ id: "m0", method: "GET", path: "/", headers: {} }],
    }),
    SEED,
    { memoryCeilingBytes: 1 },
  );
  assert.equal(run.result.metrics.memoryExceeded, true);
  assert.ok(run.result.metrics.peakRssBytes > 1);
  // The ceiling breach does not change the functional result.
  assert.equal(firstOutcome(run).result, "completed");
});

test("a normal run stays under the default memory ceiling and records peak RSS", async () => {
  const run = await runSample(
    baseSample({
      id: "mem-ok",
      requests: [{ id: "m1", method: "GET", path: "/", headers: {} }],
    }),
    SEED,
  );
  assert.equal(run.result.metrics.memoryExceeded, false);
  assert.ok(run.result.metrics.peakRssBytes > 0);
});

test("the sample timeout is enforced within its wall-clock bound", async () => {
  const sample = baseSample({
    id: "wallclock",
    middlewares: [{ stage: "pre", name: "hang-forever", order: 0 }],
    expectation: "timeout",
    timeoutMs: 100,
    requests: [{ id: "w0", method: "GET", path: "/", headers: {} }],
  });
  const run = await runSample(sample, SEED);
  assert.equal(run.result.metrics.timeoutMs, 100);
  assert.equal(firstOutcome(run).result, "timeout");
});
