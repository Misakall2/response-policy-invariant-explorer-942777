import { test } from "node:test";
import assert from "node:assert/strict";
import { minimize, signatureOf } from "../src/shrinker.js";
import { evaluateSample } from "../src/invariants.js";
import { runSample } from "../src/harness.js";
import type { Sample } from "../src/types.js";

const SEED = 24301;

test("shrinker reduces a failing sample and keeps the same failure signature", async () => {
  const sample: Sample = {
    id: "shrink-weaken",
    category: "sabotage",
    config: { xFrameOptions: { action: "deny" } },
    requests: [
      { id: "s0", method: "GET", path: "/", headers: {} },
      { id: "s1", method: "POST", path: "/x", headers: {} },
      { id: "s2", method: "GET", path: "/y", headers: {} },
    ],
    middlewares: [
      { stage: "post", name: "sabotage-weaken-frameguard", order: 0 },
    ],
    expectation: "normal",
  };

  const before = await runSample(sample, SEED);
  const beforeSig = signatureOf(
    evaluateSample(sample, before.result).violations,
  );
  assert.deepEqual(beforeSig, ["IS-03@integrator"]);

  const result = await minimize(sample, SEED);
  assert.ok(result);
  assert.equal(result.stable, true);
  assert.deepEqual(result.reducedSignature, result.originalSignature);
  // At least one redundant request was removed, and the chain core retained.
  assert.ok(result.removedRequests.length >= 1);
  assert.equal(result.reduced.middlewares.length, 1);
  assert.ok(result.reExecutions >= 2, "reduction must re-execute candidates");
});

test("shrinker rejects a reduction that changes the failure kind", async () => {
  // A benign middleware sample has no failure; minimize must return null
  // rather than invent a reduced "failing" input.
  const sample: Sample = {
    id: "shrink-none",
    category: "custom",
    config: {},
    requests: [{ id: "n0", method: "GET", path: "/", headers: {} }],
    middlewares: [{ stage: "post", name: "benign-pass-through", order: 0 }],
    expectation: "normal",
  };
  const result = await minimize(sample, SEED);
  assert.equal(result, null);
});

test("reduced sample re-executes and fails identically (no stale success reuse)", async () => {
  const sample: Sample = {
    id: "shrink-remove",
    category: "sabotage",
    config: {},
    requests: [
      { id: "r0", method: "GET", path: "/", headers: {} },
      { id: "r1", method: "GET", path: "/", headers: {} },
    ],
    middlewares: [{ stage: "post", name: "sabotage-remove-csp", order: 0 }],
    expectation: "normal",
  };
  const result = await minimize(sample, SEED);
  assert.ok(result);
  const rerun = await runSample(result.reduced, SEED);
  const sig = signatureOf(
    evaluateSample(result.reduced, rerun.result).violations,
  );
  assert.deepEqual(sig, ["IS-01@integrator"]);
});

test("config-axis reduction drops keys unnecessary to the failure", async () => {
  const sample: Sample = {
    id: "shrink-config",
    category: "sabotage",
    config: {
      xFrameOptions: { action: "deny" },
      referrerPolicy: { policy: "origin" },
      xDnsPrefetchControl: { allow: true },
    },
    requests: [{ id: "c0", method: "GET", path: "/", headers: {} }],
    middlewares: [
      { stage: "post", name: "sabotage-weaken-frameguard", order: 0 },
    ],
    expectation: "normal",
  };
  const result = await minimize(sample, SEED);
  assert.ok(result);
  // The frameguard weakening does not need referrer/dns config to reproduce.
  assert.ok(result.removedConfigKeys.includes("referrerPolicy"));
  assert.equal(result.stable, true);
});
