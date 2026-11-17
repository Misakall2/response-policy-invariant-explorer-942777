/**
 * Finite, reproducible configuration/request matrix.
 *
 * The option keys and value domains are taken from Helmet's public interfaces
 * (per-middleware README + exported option types). Two layers:
 *
 *  1. Hand-built anchor samples: one per required coverage class
 *     (default, custom, dynamic random values, disabled, report-only, invalid).
 *  2. Seeded fuzz samples: bounded random combinations drawn ONLY from the
 *     documented value domains. Same seed => identical matrix, forever.
 *
 * Disabled policies are first-class coverage, never anomalies.
 */
import { SeededRng } from "./rng.js";
import {
  DYNAMIC_DIRECTIVE_MARKER,
  type RequestSpec,
  type Sample,
} from "./types.js";

const METHODS = ["GET", "POST", "HEAD", "OPTIONS"] as const;
const PATHS = [
  "/",
  "/login",
  "/api/v1/items",
  "/static/app.js",
  "/health",
] as const;
const HEADER_VARIANTS: ReadonlyArray<Record<string, string>> = [
  {},
  { "x-request-id": "fixed-client-id" },
  { "x-request-id": "fixed-client-id", accept: "application/json" },
  { "x-forwarded-proto": "https", "user-agent": "matrix-agent/1.0" },
];

function makeRequests(
  rng: SeededRng,
  prefix: string,
  count: number,
): RequestSpec[] {
  const out: RequestSpec[] = [];
  for (let i = 0; i < count; i++) {
    out.push({
      id: `${prefix}-req${i}`,
      method: rng.pick(METHODS),
      path: rng.pick(PATHS),
      headers: rng.pick(HEADER_VARIANTS),
    });
  }
  return out;
}

/** Dynamic nonce directive; the factory turns the marker into a req function. */
function dynamicCsp(extra?: Record<string, unknown>) {
  return {
    directives: {
      "script-src": ["'self'", DYNAMIC_DIRECTIVE_MARKER],
      ...extra,
    },
  };
}

function anchors(rng: SeededRng): Sample[] {
  return [
    {
      id: "anchor-default",
      category: "default",
      config: {},
      requests: makeRequests(rng, "anchor-default", 3),
      middlewares: [],
      expectation: "normal",
      notes: "Documented default policy set; COEP off by contract.",
    },
    {
      id: "anchor-custom-enums",
      category: "custom",
      config: {
        crossOriginEmbedderPolicy: { policy: "credentialless" },
        crossOriginOpenerPolicy: { policy: "same-origin-allow-popups" },
        crossOriginResourcePolicy: { policy: "cross-origin" },
        referrerPolicy: { policy: ["strict-origin", "no-referrer"] },
        xFrameOptions: { action: "deny" },
        xPermittedCrossDomainPolicies: { permittedPolicies: "by-content-type" },
        strictTransportSecurity: { maxAge: 63072000, preload: true },
        xDnsPrefetchControl: { allow: true },
      },
      requests: makeRequests(rng, "anchor-custom", 3),
      middlewares: [],
      expectation: "normal",
    },
    {
      id: "anchor-dynamic-nonce",
      category: "dynamic",
      config: { contentSecurityPolicy: dynamicCsp() },
      // Five interleaved requests: per-request nonces must never cross over.
      requests: makeRequests(rng, "anchor-dynamic", 5),
      middlewares: [],
      expectation: "normal",
      notes:
        "CSP directive function evaluated per request from seeded per-request tokens.",
    },
    {
      id: "anchor-disabled-policies",
      category: "disabled",
      config: {
        contentSecurityPolicy: false,
        strictTransportSecurity: false,
        xFrameOptions: false,
        crossOriginOpenerPolicy: false,
        xPoweredBy: false,
      },
      requests: makeRequests(rng, "anchor-disabled", 3),
      middlewares: [],
      expectation: "normal",
      notes:
        "Intentional opt-outs. Absence of these headers is contract-compliant and must never be flagged.",
    },
    {
      id: "anchor-report-only",
      category: "report-only",
      config: {
        contentSecurityPolicy: {
          reportOnly: true,
          directives: { "default-src": ["'self'"] },
        },
      },
      requests: makeRequests(rng, "anchor-report", 3),
      middlewares: [],
      expectation: "normal",
    },
    {
      id: "anchor-csp-useeffects-false",
      category: "custom",
      config: {
        contentSecurityPolicy: {
          useDefaults: false,
          directives: {
            "default-src": ["'self'"],
            "script-src": ["'self'"],
            "object-src": ["'none'"],
          },
        },
      },
      requests: makeRequests(rng, "anchor-nodefaults", 2),
      middlewares: [],
      expectation: "normal",
    },
    {
      id: "anchor-csp-directive-null",
      category: "custom",
      config: {
        contentSecurityPolicy: {
          directives: { "style-src": null, "img-src": null },
        },
      },
      requests: makeRequests(rng, "anchor-null", 2),
      middlewares: [],
      expectation: "normal",
    },
    {
      id: "anchor-invalid-hsts-maxage",
      category: "invalid",
      config: { strictTransportSecurity: { maxAge: -1 } },
      requests: makeRequests(rng, "anchor-badhsts", 1),
      middlewares: [],
      expectation: "error-expected",
      expectedErrorFragment: "not a valid value for maxAge",
    },
    {
      id: "anchor-invalid-alias-dup",
      category: "invalid",
      config: { strictTransportSecurity: {}, hsts: {} },
      requests: makeRequests(rng, "anchor-dupalias", 1),
      middlewares: [],
      expectation: "error-expected",
      expectedErrorFragment: "option was specified twice",
    },
    {
      id: "anchor-invalid-csp-empty",
      category: "invalid",
      config: {
        contentSecurityPolicy: {
          useDefaults: false,
          directives: { "object-src": ["'none'"] },
        },
      },
      requests: makeRequests(rng, "anchor-emptycsp", 1),
      middlewares: [],
      expectation: "error-expected",
      expectedErrorFragment: "needs a default-src",
    },
    {
      id: "anchor-invalid-enum",
      category: "invalid",
      config: { crossOriginResourcePolicy: { policy: "bogus-policy" } },
      requests: makeRequests(rng, "anchor-badenum", 1),
      middlewares: [],
      expectation: "error-expected",
      expectedErrorFragment: "does not support the",
    },
    {
      id: "anchor-timeout-hang",
      category: "invalid",
      config: {},
      requests: makeRequests(rng, "anchor-timeout", 1),
      middlewares: [{ stage: "pre", name: "hang-forever", order: 0 }],
      expectation: "timeout",
      timeoutMs: 250,
      notes:
        "Proves timeout and thrown exceptions are reported as distinct outcomes.",
    },
  ];
}

const ENUM_DOMAINS: Record<string, readonly string[]> = {
  crossOriginEmbedderPolicy: ["require-corp", "credentialless", "unsafe-none"],
  crossOriginOpenerPolicy: [
    "same-origin",
    "same-origin-allow-popups",
    "noopener-allow-popups",
    "unsafe-none",
  ],
  crossOriginResourcePolicy: ["same-origin", "same-site", "cross-origin"],
  xPermittedCrossDomainPolicies: [
    "none",
    "master-only",
    "by-content-type",
    "all",
  ],
};
const REFERRER_TOKENS = [
  "no-referrer",
  "strict-origin",
  "origin",
  "strict-origin-when-cross-origin",
];
const XFO_ACTIONS = ["sameorigin", "deny"];

/** Bounded seeded fuzz: every value still comes from a documented domain. */
function fuzz(rng: SeededRng, count: number): Sample[] {
  const samples: Sample[] = [];
  const allKeys = [
    "crossOriginEmbedderPolicy",
    "crossOriginOpenerPolicy",
    "crossOriginResourcePolicy",
    "referrerPolicy",
    "xFrameOptions",
    "xPermittedCrossDomainPolicies",
    "strictTransportSecurity",
    "xDnsPrefetchControl",
  ];

  for (let i = 0; i < count; i++) {
    const config: Record<string, unknown> = {};
    const chosen = rng.shuffle(allKeys).slice(0, rng.int(1, 4));
    for (const key of chosen) {
      switch (key) {
        case "crossOriginEmbedderPolicy":
        case "crossOriginOpenerPolicy":
        case "crossOriginResourcePolicy":
        case "xPermittedCrossDomainPolicies": {
          const domain = ENUM_DOMAINS[key];
          if (!domain) break;
          const value = rng.pick(domain);
          config[key] =
            key === "xPermittedCrossDomainPolicies"
              ? { permittedPolicies: value }
              : { policy: value };
          break;
        }
        case "referrerPolicy":
          config[key] =
            rng.next() < 0.5
              ? { policy: rng.pick(REFERRER_TOKENS) }
              : {
                  policy: rng.shuffle(REFERRER_TOKENS).slice(0, rng.int(1, 2)),
                };
          break;
        case "xFrameOptions":
          config[key] = { action: rng.pick(XFO_ACTIONS) };
          break;
        case "strictTransportSecurity":
          config[key] = {
            maxAge: rng.pick([0, 3600, 31536000]),
            includeSubDomains: rng.next() < 0.5,
            preload: rng.next() < 0.3,
          };
          break;
        case "xDnsPrefetchControl":
          config[key] = { allow: rng.next() < 0.5 };
          break;
      }
    }

    // Occasionally disable a default-on policy and occasionally make the CSP
    // dynamic, so every coverage class appears under fuzzing too.
    if (rng.next() < 0.3) config.xFrameOptions = false;
    if (rng.next() < 0.25) {
      config.contentSecurityPolicy = dynamicCsp();
    } else if (rng.next() < 0.2) {
      config.contentSecurityPolicy = false;
    }

    samples.push({
      id: `fuzz-${i.toString().padStart(2, "0")}`,
      category: "fuzz",
      config,
      requests: makeRequests(rng, `fuzz${i}`, rng.int(2, 4)),
      middlewares: [],
      expectation: "normal",
    });
  }
  return samples;
}

export function buildMatrix(
  seed: number,
  fuzzCount = 8,
): {
  samples: Sample[];
  seed: number;
} {
  const rng = new SeededRng(seed);
  // Two independent streams so anchors stay stable even if fuzzCount changes.
  const anchorRng = new SeededRng((seed ^ 0xa11ce) >>> 0);
  const fuzzRng = new SeededRng((seed ^ 0xf02d) >>> 0);
  const samples = [...anchors(anchorRng), ...fuzz(fuzzRng, fuzzCount)];
  void rng;
  return { samples, seed };
}
