import { test } from "node:test";
import assert from "node:assert/strict";
import { buildMatrix } from "../src/matrix.js";
import { sabotageSamples } from "../src/factory.js";
import { DYNAMIC_DIRECTIVE_MARKER, type Sample } from "../src/types.js";

test("matrix is identical for the same seed", () => {
  const a = buildMatrix(4242, 8);
  const b = buildMatrix(4242, 8);
  assert.deepEqual(
    JSON.parse(JSON.stringify(a)),
    JSON.parse(JSON.stringify(b)),
  );
});

test("matrix covers every required policy class", () => {
  const { samples } = buildMatrix(4242, 8);
  const categories = new Set(samples.map((s) => s.category));
  const required: Array<Sample["category"]> = [
    "default",
    "custom",
    "dynamic",
    "disabled",
    "report-only",
    "invalid",
    "fuzz",
  ];
  for (const category of required) {
    assert.ok(categories.has(category), `missing category ${category}`);
  }
});

test("invalid samples always carry an expected error fragment", () => {
  const { samples } = buildMatrix(4242, 8);
  for (const s of samples.filter((x) => x.expectation === "error-expected")) {
    assert.ok(s.expectedErrorFragment && s.expectedErrorFragment.length > 0);
  }
});

test("every sample interleaves at least one request and ids are unique", () => {
  const { samples } = buildMatrix(4242, 8);
  const sampleIds = new Set<string>();
  for (const s of samples) {
    assert.ok(s.requests.length >= 1);
    assert.ok(!sampleIds.has(s.id), `duplicate sample id ${s.id}`);
    sampleIds.add(s.id);
    const reqIds = new Set(s.requests.map((r) => r.id));
    assert.equal(reqIds.size, s.requests.length, "request ids must be unique");
  }
});

test("dynamic samples use the serializable function marker", () => {
  const { samples } = buildMatrix(4242, 8);
  const dynamic = samples.find((s) => s.category === "dynamic");
  if (!dynamic) throw new Error("expected a dynamic sample in the matrix");
  const scriptSrc = (
    dynamic.config.contentSecurityPolicy as {
      directives: Record<string, unknown>;
    }
  ).directives["script-src"];
  assert.deepEqual(scriptSrc, ["'self'", DYNAMIC_DIRECTIVE_MARKER]);
  // Entire config stays JSON-serializable.
  assert.doesNotThrow(() => JSON.stringify(dynamic.config));
});

test("sabotage set covers each integrator invariant and positions post-helmet", () => {
  const sab = sabotageSamples(4242);
  const names = new Set(sab.map((s) => s.middlewares[0]?.name));
  for (const n of [
    "sabotage-remove-csp",
    "sabotage-weaken-frameguard",
    "sabotage-duplicate-hsts",
    "sabotage-inject-csp-report",
  ]) {
    assert.ok(names.has(n));
  }
  assert.ok(sab.every((s) => s.middlewares[0]?.stage === "post"));
});

test("fuzz values only come from documented domains (no arbitrary bytes)", () => {
  const { samples } = buildMatrix(4242, 8);
  const allowed: Record<string, string[]> = {
    crossOriginResourcePolicy: ["same-origin", "same-site", "cross-origin"],
  };
  for (const s of samples.filter((x) => x.category === "fuzz")) {
    const corp = s.config.crossOriginResourcePolicy as
      { policy?: string } | undefined;
    if (corp?.policy) {
      const domain = allowed.crossOriginResourcePolicy;
      assert.ok(domain?.includes(corp.policy));
    }
  }
});
