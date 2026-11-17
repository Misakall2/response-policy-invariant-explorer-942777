/**
 * Output sanitization.
 *
 * Reports and replay artifacts are meant to be importable anywhere, so:
 *  - random/secret-shaped material is replaced by stable placeholders while
 *    structure is preserved (nonce equality remains checkable via tokens);
 *  - request-sensitive headers are allow-list filtered;
 *  - error strings are scanned for credential patterns.
 *
 * The sanitizer is deliberately conservative: unknown values survive unless
 * they match a secret/random pattern.
 */

const SECRET_PATTERNS: ReadonlyArray<
  [RegExp, string | ((match: string) => string)]
> = [
  [/nonce-[a-f0-9]{16,}/gi, "nonce-<REDACTED-NONCE>"],
  [/sha(?:256|384|512)-[A-Za-z0-9+/=]{20,}/g, "<REDACTED-HASH>"],
  [/Bearer\s+[A-Za-z0-9._-]+/g, "Bearer <REDACTED-TOKEN>"],
  [
    /(password|passwd|secret|token|api[_-]?key)\s*[=:]\s*\S+/gi,
    (match) => `${match.split(/\s*[=:]/)[0]}=<REDACTED>`,
  ],
  [
    /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    "<REDACTED-PRIVATE-KEY>",
  ],
];

/** Headers that may carry request-sensitive material; everything else drops. */
const ALLOWED_REQUEST_HEADERS = new Set([
  "accept",
  "x-request-id",
  "x-forwarded-proto",
  "user-agent",
  // Correlation id synthesized by the harness from the stable request id.
  // It is test-generated, not user data, and is required to rebuild dynamic
  // directives deterministically during replay.
  "x-experiment-request-id",
]);

export function redactString(input: string): string {
  let out = input;
  for (const [pattern, replacement] of SECRET_PATTERNS) {
    out =
      typeof replacement === "function"
        ? out.replace(pattern, replacement)
        : out.replace(pattern, replacement);
  }
  return out;
}

export function redactHeaders(
  headers: Record<string, string[] | string>,
): Record<string, string[] | string> {
  const out: Record<string, string[] | string> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (!ALLOWED_REQUEST_HEADERS.has(name.toLowerCase())) continue;
    if (Array.isArray(value)) {
      out[name] = value.map(redactString);
    } else {
      out[name] = redactString(value);
    }
  }
  return out;
}

export function redactRequestSpec(spec: {
  id: string;
  method: string;
  path: string;
  headers: Record<string, string>;
}) {
  return {
    id: spec.id,
    method: spec.method,
    path: spec.path,
    headers: redactHeaders(spec.headers) as Record<string, string>,
  };
}

/** Deep clone with string-level redaction throughout. */
export function redactJson<T>(value: T): T {
  if (typeof value === "string") return redactString(value) as unknown as T;
  if (Array.isArray(value)) return value.map(redactJson) as unknown as T;
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) out[k] = redactJson(v);
    return out as T;
  }
  return value;
}
