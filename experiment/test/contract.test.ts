import { test } from "node:test";
import assert from "node:assert/strict";
import {
  CSP_ENFORCING_HEADER,
  CSP_REPORT_ONLY_HEADER,
  DEFAULT_CSP,
  INVARIANTS,
  predict,
} from "../src/contract.js";

test("oracle predicts the documented default header set", () => {
  const e = predict({});
  assert.equal(
    e.libraryHeaders[CSP_ENFORCING_HEADER.toLowerCase()],
    DEFAULT_CSP,
  );
  assert.equal(e.libraryHeaders["x-frame-options"], "SAMEORIGIN");
  assert.equal(
    e.libraryHeaders["strict-transport-security"],
    "max-age=31536000; includeSubDomains",
  );
  // COEP is off by contract.
  assert.ok(e.absentHeaders.includes("cross-origin-embedder-policy"));
});

test("a disabled policy is predicted absent, never as an error/finding", () => {
  const e = predict({ xFrameOptions: false, contentSecurityPolicy: false });
  assert.ok(e.absentHeaders.includes("x-frame-options"));
  assert.ok(e.absentHeaders.includes("content-security-policy"));
  assert.ok(e.absentHeaders.includes("content-security-policy-report-only"));
  assert.equal(e.buildError, undefined);
});

test("oracle independently computes custom enum and HSTS values", () => {
  const e = predict({
    crossOriginResourcePolicy: { policy: "cross-origin" },
    strictTransportSecurity: {
      maxAge: 100,
      preload: true,
      includeSubDomains: false,
    },
    xFrameOptions: { action: "deny" },
  });
  assert.equal(
    e.libraryHeaders["cross-origin-resource-policy"],
    "cross-origin",
  );
  assert.equal(
    e.libraryHeaders["strict-transport-security"],
    "max-age=100; preload",
  );
  assert.equal(e.libraryHeaders["x-frame-options"], "DENY");
});

test("oracle flags invalid configs with build errors", () => {
  assert.ok(predict({ strictTransportSecurity: { maxAge: -1 } }).buildError);
  assert.ok(
    predict({ crossOriginResourcePolicy: { policy: "nope" } }).buildError,
  );
  assert.ok(
    predict({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: { "object-src": ["'none'"] },
      },
    }).buildError,
  );
});

test("report-only selects the report-only header and predicts enforcing absent", () => {
  const e = predict({
    contentSecurityPolicy: {
      reportOnly: true,
      useDefaults: false,
      directives: { "default-src": ["'self'"] },
    },
  });
  assert.equal(
    e.libraryHeaders[CSP_REPORT_ONLY_HEADER.toLowerCase()],
    "default-src 'self'",
  );
  assert.ok(e.absentHeaders.includes(CSP_ENFORCING_HEADER.toLowerCase()));
});

test("invariant catalog keeps library and integrator provenance distinct", () => {
  const entries = Object.values(INVARIANTS);
  assert.ok(
    entries.every((inv) => ["library", "integrator"].includes(inv.provenance)),
  );
  const library = entries.filter((inv) => inv.provenance === "library");
  const integrator = entries.filter((inv) => inv.provenance === "integrator");
  assert.ok(library.length >= 8);
  assert.ok(integrator.length === 4);
  // Every invariant states its contractual basis.
  for (const inv of entries) assert.ok(inv.basis.length > 0);
});

test("CSP null directives remove default entries without dropping default-src", () => {
  const e = predict({
    contentSecurityPolicy: { directives: { "style-src": null } },
  });
  const csp = e.libraryHeaders["content-security-policy"];
  assert.ok(csp !== undefined);
  assert.ok(!csp.includes("style-src"));
  assert.ok(csp.startsWith("default-src 'self'"));
});
