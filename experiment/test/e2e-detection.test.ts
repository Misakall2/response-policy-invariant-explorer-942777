/**
 * End-to-end proof of the detection + reduction chain:
 *  - a middleware that deliberately breaks a security header IS detected,
 *    attributed to the integrator stage, minimized, and re-reproduced;
 *  - normal configurations and benign downstream middlewares produce ZERO
 *    findings (no blanket false positives);
 *  - intentional policy disablement is never counted as a vulnerability.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { runSample } from "../src/harness.js";
import { evaluateSample } from "../src/invariants.js";
import { buildMatrix } from "../src/matrix.js";
import { sabotageSamples } from "../src/factory.js";
import { minimize, signatureOf } from "../src/shrinker.js";
import type { Sample } from "../src/types.js";

const SEED = 24301;

test("every sabotage middleware is detected at the integrator stage", async () => {
  const expectedInvariant: Record<string, string> = {
    "sabotage-remove-csp": "IS-01",
    "sabotage-weaken-frameguard": "IS-03",
    "sabotage-duplicate-hsts": "IS-02",
    "sabotage-inject-csp-report": "IS-04",
  };
  for (const sample of sabotageSamples(SEED)) {
    const run = await runSample(sample, SEED);
    const evaluation = evaluateSample(sample, run.result);
    const ids = new Set(evaluation.violations.map((v) => v.invariantId));
    const name = sample.middlewares[0]?.name ?? "";
    const expected = expectedInvariant[name];
    if (!expected) throw new Error(`no expectation registered for ${name}`);
    assert.ok(
      ids.has(expected),
      `${name} should trigger ${expected}, got ${[...ids]}`,
    );
    // Crucial attribution: nothing may be blamed on the library itself.
    assert.ok(
      evaluation.violations.every((v) => v.stage === "integrator"),
      `${name}: downstream damage must not be mislabeled as a Helmet result`,
    );
    // And library-stage invariants stay green.
    for (const [id, status] of Object.entries(evaluation.checks)) {
      if (id.startsWith("LC-") && id !== "LC-06")
        assert.notEqual(status, "fail");
    }
  }
});

test("each detected sabotage can be minimized and re-reproduced", async () => {
  for (const sample of sabotageSamples(SEED)) {
    const shrink = await minimize(sample, SEED);
    if (!shrink) throw new Error(`${sample.id} should be reducible`);
    assert.equal(shrink.stable, true);
    assert.deepEqual(shrink.reducedSignature, shrink.originalSignature);
  }
});

test("normal matrix produces no violations (no false positives)", async () => {
  const { samples } = buildMatrix(SEED, 8);
  for (const sample of samples) {
    const run = await runSample(sample, SEED);
    const evaluation = evaluateSample(sample, run.result);
    assert.deepEqual(
      evaluation.violations,
      [],
      `normal sample ${sample.id} produced unexpected findings`,
    );
  }
});

test("benign downstream middlewares do not trip integrator invariants", async () => {
  const sample: Sample = {
    id: "benign",
    category: "custom",
    config: {},
    requests: [
      { id: "b0", method: "GET", path: "/", headers: {} },
      { id: "b1", method: "HEAD", path: "/z", headers: {} },
    ],
    middlewares: [
      { stage: "pre", name: "benign-pass-through", order: 0 },
      { stage: "post", name: "benign-custom-header", order: 0 },
      { stage: "post", name: "benign-pass-through", order: 1 },
    ],
    expectation: "normal",
  };
  const run = await runSample(sample, SEED);
  const evaluation = evaluateSample(sample, run.result);
  assert.deepEqual(evaluation.violations, []);
  // Non-security custom header is allowed through without an IS-04 finding.
  const wire = run.result.requestOutcomes[0]?.wireHeaders ?? {};
  assert.equal(wire["x-app-trace"]?.[0], "ok");
});

test("intentionally disabled policies are compliant, never vulnerabilities", async () => {
  const sample: Sample = {
    id: "disabled-is-ok",
    category: "disabled",
    config: {
      contentSecurityPolicy: false,
      xFrameOptions: false,
      strictTransportSecurity: false,
      xPoweredBy: false,
    },
    requests: [{ id: "d0", method: "GET", path: "/", headers: {} }],
    middlewares: [],
    expectation: "normal",
  };
  const run = await runSample(sample, SEED);
  const evaluation = evaluateSample(sample, run.result);
  assert.deepEqual(evaluation.violations, []);
  // The disabled headers are simply absent on the wire.
  const wire = run.result.requestOutcomes[0]?.wireHeaders ?? {};
  assert.equal(wire["content-security-policy"], undefined);
  assert.equal(wire["x-frame-options"], undefined);
});

test("failure signature distinguishes different invariant classes", async () => {
  const remove = sabotageSamples(SEED).find(
    (s) => s.id === "sabotage-remove-csp",
  );
  const weaken = sabotageSamples(SEED).find(
    (s) => s.id === "sabotage-weaken-frameguard",
  );
  if (!remove || !weaken) throw new Error("missing expected sabotage samples");
  const sig = async (s: Sample) =>
    signatureOf(
      evaluateSample(s, (await runSample(s, SEED)).result).violations,
    );
  assert.notDeepEqual(await sig(remove), await sig(weaken));
});
