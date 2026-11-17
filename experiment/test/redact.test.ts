import { test } from "node:test";
import assert from "node:assert/strict";
import { redactJson, redactRequestSpec, redactString } from "../src/redact.js";

test("redacts nonces and secret-shaped values while keeping structure", () => {
  const input = "script-src 'self' 'nonce-0123456789abcdef0123456789abcdef'";
  const out = redactString(input);
  assert.ok(!out.includes("0123456789abcdef"));
  assert.ok(out.includes("<REDACTED-NONCE>"));
  assert.ok(out.startsWith("script-src 'self'"));
});

test("redacts bearer tokens and password fields", () => {
  assert.match(
    redactString("Authorization: Bearer abc.def-123"),
    /Bearer <REDACTED-TOKEN>/,
  );
  assert.match(redactString("password=hunter2"), /password=<REDACTED>/);
});

test("request allow-list drops sensitive headers but keeps correlation id", () => {
  const spec = {
    id: "req-1",
    method: "GET",
    path: "/",
    headers: {
      cookie: "session=supersecret",
      authorization: "Bearer xyz",
      "x-request-id": "client-1",
      "x-experiment-request-id": "req-1",
    },
  };
  const out = redactRequestSpec(spec);
  assert.equal(out.headers.cookie, undefined);
  assert.equal(out.headers.authorization, undefined);
  assert.equal(out.headers["x-request-id"], "client-1");
  assert.equal(out.headers["x-experiment-request-id"], "req-1");
  assert.equal(out.id, "req-1");
});

test("redactJson walks nested structures", () => {
  const out = redactJson({
    a: ["'nonce-aaaaaaaaaaaaaaaa'", "safe"],
    b: { c: "token=abcd1234" },
    n: 42,
  });
  assert.ok(JSON.stringify(out).includes("<REDACTED-NONCE>"));
  assert.ok(JSON.stringify(out).includes("token=<REDACTED>"));
  assert.equal(out.n, 42);
});
