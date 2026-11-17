/**
 * Reconstructs runnable middleware from serialized sample specs.
 *
 *  - Helmet options are deep-cloned first (the harness needs an untouched
 *    snapshot for the LC-07 mutation check).
 *  - DYNAMIC_DIRECTIVE_MARKER entries become real (req,res) functions whose
 *    output is derived from the run seed and the stable request id, so values
 *    are per-request distinct yet fully reproducible.
 *  - Named extra middlewares are plain connect-style functions. The
 *    `sabotage-*` family deliberately breaks security headers AFTER Helmet ran
 *    and is the proof that detection + reduction works; they live in test
 *    code, never inside the upstream library.
 */
import helmet from "../../index.js";
import { SeededRng } from "./rng.js";
import {
  DYNAMIC_DIRECTIVE_MARKER,
  type MiddlewareSpec,
  type Sample,
} from "./types.js";

type ConnectMiddleware = (
  req: { headers: Record<string, string>; url?: string; method?: string },
  res: {
    setHeader: (n: string, v: string | string[]) => void;
    removeHeader: (n: string) => void;
    getHeader: (n: string) => unknown;
    appendHeader?: (n: string, v: string) => void;
  },
  next: (err?: unknown) => void,
) => void;

export function cloneConfig(config: unknown): Record<string, unknown> {
  return structuredClone(config) as Record<string, unknown>;
}

/** Replace every marker with a seeded per-request nonce function. */
function hydrateDirectives(
  config: Record<string, unknown>,
  seed: number,
): void {
  const csp = config.contentSecurityPolicy as
    { directives?: Record<string, unknown> } | undefined | false;
  if (!csp || typeof csp !== "object" || !csp.directives) return;
  for (const [name, value] of Object.entries(csp.directives)) {
    if (Array.isArray(value)) {
      csp.directives[name] = value.map((entry) =>
        entry === DYNAMIC_DIRECTIVE_MARKER
          ? (req: { headers: Record<string, string> }) => {
              const requestId =
                req.headers["x-experiment-request-id"] ?? "unknown";
              const rng = new SeededRng((seed ^ hash(requestId)) >>> 0);
              return `'nonce-${rng.token(`nonce:${requestId}`, 16)}'`;
            }
          : entry,
      );
    }
  }
}

function hash(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

/**
 * Extra middlewares addressable by name from a serialized MiddlewareSpec.
 * None of these touch Helmet internals; they only use the public res API.
 */
export const EXTRA_MIDDLEWARES: Record<string, ConnectMiddleware> = {
  /** Strips a policy header after Helmet ran (IS-01 violation). */
  "sabotage-remove-csp": (_req, res, next) => {
    res.removeHeader("Content-Security-Policy");
    res.removeHeader("Content-Security-Policy-Report-Only");
    next();
  },

  /** Overwrites a policy with a weaker value (IS-03 violation). */
  "sabotage-weaken-frameguard": (_req, res, next) => {
    res.setHeader("X-Frame-Options", "ALLOWALL");
    next();
  },

  /** Emits a second, conflicting header field (IS-02 violation). */
  "sabotage-duplicate-hsts": (_req, res, next) => {
    const existing = res.getHeader("Strict-Transport-Security");
    if (existing !== undefined) {
      res.setHeader("Strict-Transport-Security", [
        String(existing),
        "max-age=0",
      ]);
    }
    next();
  },

  /** Adds an unplanned policy header in the final response (IS-04). */
  "sabotage-inject-csp-report": (_req, res, next) => {
    res.setHeader("Content-Security-Policy-Report-Only", "default-src 'none'");
    next();
  },

  /**
   * Fault INSIDE the library stage: swaps Helmet's own CSP output right after
   * the fact, but is structurally positioned as a pre-middleware using the
   * public API only. Used to prove library-stage attribution. It removes the
   * header before Helmet runs, then Helmet re-adds it — so instead this one
   * appends a duplicate at the library boundary.
   */
  "library-fault-duplicate-csp": (_req, res, next) => {
    const existing = res.getHeader("Content-Security-Policy");
    if (existing !== undefined) {
      res.setHeader("Content-Security-Policy", [
        String(existing),
        "default-src *",
      ]);
    }
    next();
  },

  /** Never calls next(): drives the timeout path, distinct from exceptions. */
  "hang-forever": () => {},

  /** Throws synchronously inside the chain (error path, not timeout). */
  "throw-error": (_req, _res, next) => {
    next(new Error("synthetic downstream failure"));
  },

  /** Benign observer: records nothing on res, must never cause a finding. */
  "benign-pass-through": (_req, _res, next) => {
    next();
  },

  /** Benign non-security header; policy headers are untouched. */
  "benign-custom-header": (_req, res, next) => {
    res.setHeader("X-App-Trace", "ok");
    next();
  },
};

export type BuiltChain = {
  middleware: ReturnType<typeof helmet>;
  pre: ConnectMiddleware[];
  post: ConnectMiddleware[];
};

export function buildChain(sample: Sample, seed: number): BuiltChain {
  const options = cloneConfig(sample.config);
  hydrateDirectives(options, seed);
  const middleware = helmet(options as never);

  const resolve = (spec: MiddlewareSpec): ConnectMiddleware => {
    const fn = EXTRA_MIDDLEWARES[spec.name];
    if (!fn) throw new Error(`unknown extra middleware: ${spec.name}`);
    return fn;
  };
  const pre = sample.middlewares
    .filter((m) => m.stage === "pre")
    .sort((a, b) => a.order - b.order)
    .map(resolve);
  const post = sample.middlewares
    .filter((m) => m.stage === "post")
    .sort((a, b) => a.order - b.order)
    .map(resolve);

  return { middleware, pre, post };
}

/**
 * Sabotage samples used by the detection/reduction proof. Each keeps normal
 * configs so the failure is unambiguously attributable to the extra chain.
 */
export function sabotageSamples(seed: number): Sample[] {
  const base = (id: string, name: string, stage: "pre" | "post"): Sample => ({
    id,
    category: "sabotage",
    config: {},
    requests: [
      {
        id: `${id}-req0`,
        method: "GET",
        path: "/",
        headers: {},
      },
      {
        id: `${id}-req1`,
        method: "POST",
        path: "/login",
        headers: { "x-request-id": "fixed-client-id" },
      },
    ],
    middlewares: [{ stage, name, order: 0 }],
    expectation: "normal",
    notes: `Deliberate ${name} used to validate detection and reduction. Seed=${seed}.`,
  });

  return [
    base("sabotage-remove-csp", "sabotage-remove-csp", "post"),
    base("sabotage-weaken-frameguard", "sabotage-weaken-frameguard", "post"),
    base("sabotage-duplicate-hsts", "sabotage-duplicate-hsts", "post"),
    base("sabotage-inject-report", "sabotage-inject-csp-report", "post"),
  ];
}
