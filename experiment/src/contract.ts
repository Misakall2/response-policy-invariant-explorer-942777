/**
 * Invariant catalog and the static prediction oracle.
 *
 * Two provenance classes are kept strictly separate:
 *
 *  - "library":    guarantees derived from Helmet's own public contract
 *                  (README, per-middleware READMEs, source validation logic
 *                  and the upstream test suite). A violation here means the
 *                  library under test did not honor its documented behavior.
 *                  Deliberately disabling a policy (option `false`) is part
 *                  of the contract and is NEVER treated as a vulnerability.
 *
 *  - "integrator": security requirements of the application integrating
 *                  Helmet. They evaluate the FINAL response (after every
 *                  downstream middleware), so a downstream test middleware
 *                  breaking a header is correctly attributed to the
 *                  integrator stage, not mislabeled as a Helmet defect.
 *
 * The oracle below predicts, from a serialized sample config alone, what the
 * library must produce. It is intentionally a second, independent
 * implementation of the documented rules — not a copy of Helmet internals.
 */

export type InvariantProvenance = "library" | "integrator";
export type Stage = "build" | "library" | "integrator" | "transport";

export type InvariantDef = {
  id: string;
  provenance: InvariantProvenance;
  /** Stage at which a failure of this invariant is recorded. */
  stage: Stage;
  title: string;
  /** Contract basis, with the upstream source it was derived from. */
  basis: string;
};

export const INVARIANTS: Record<string, InvariantDef> = {
  "LC-01": {
    id: "LC-01",
    provenance: "library",
    stage: "library",
    title: "Default helmet() emits exactly the documented default header set",
    basis:
      "README 'Defaults' + test/index.test.ts 'includes all middleware, except COEP, with their default options'",
  },
  "LC-02": {
    id: "LC-02",
    provenance: "library",
    stage: "library",
    title:
      "Every enabled policy emits exactly one header; a disabled policy (false) emits none",
    basis:
      "Each middleware calls res.setHeader exactly once per enabled policy; index.ts skips middleware functions for false options. Disabling is a documented feature, not a finding.",
  },
  "LC-03": {
    id: "LC-03",
    provenance: "library",
    stage: "library",
    title: "Library-stage header values match the static configuration oracle",
    basis:
      "Per-middleware README value rules (policy allow-lists, HSTS directive assembly, XFO uppercasing, CSP directive serialization)",
  },
  "LC-04": {
    id: "LC-04",
    provenance: "library",
    stage: "library",
    title:
      "CSP reportOnly writes Content-Security-Policy-Report-Only and never Content-Security-Policy",
    basis: "middlewares/content-security-policy/index.ts headerName selection",
  },
  "LC-05": {
    id: "LC-05",
    provenance: "library",
    stage: "library",
    title:
      "Dynamic directive values are evaluated per request and never leak across requests",
    basis:
      "CSP functions are invoked with (req, res) on every request; values are not cached on the shared middleware instance",
  },
  "LC-06": {
    id: "LC-06",
    provenance: "library",
    stage: "build",
    title:
      "Invalid configurations fail at middleware construction with a defined error",
    basis:
      "Validation throws at factory time (unknown policies, bad maxAge, duplicate aliases, empty CSP)",
  },
  "LC-07": {
    id: "LC-07",
    provenance: "library",
    stage: "build",
    title:
      "The shared options object is not mutated by constructing or running middleware",
    basis:
      "HelmetOptions is Readonly and is only read; integrators may share one config object across requests",
  },
  "LC-08": {
    id: "LC-08",
    provenance: "library",
    stage: "library",
    title:
      "Each middleware calls next() exactly once and the chain terminates normally",
    basis:
      "index.ts internalNext driver; every middleware ends with next()/next(err)",
  },
  "LC-09": {
    id: "LC-09",
    provenance: "library",
    stage: "library",
    title: "xPoweredBy removes a pre-existing X-Powered-By header",
    basis: "middlewares/x-powered-by/index.ts res.removeHeader",
  },
  "IS-01": {
    id: "IS-01",
    provenance: "integrator",
    stage: "integrator",
    title:
      "Final responses retain every enabled policy header (downstream code must not strip them)",
    basis:
      "Integrator security requirement; the library cannot control code running after it. An explicitly disabled policy is out of scope by definition.",
  },
  "IS-02": {
    id: "IS-02",
    provenance: "integrator",
    stage: "integrator",
    title:
      "Final policy headers are single-valued (no duplicated header fields)",
    basis:
      "Integrator requirement: duplicate/conflicting policy headers create ambiguous browser behavior",
  },
  "IS-03": {
    id: "IS-03",
    provenance: "integrator",
    stage: "integrator",
    title:
      "Final header values equal the values Helmet produced (no downstream weakening/override)",
    basis:
      "Integrator requirement; distinguishes a downstream override from the library's own output",
  },
  "IS-04": {
    id: "IS-04",
    provenance: "integrator",
    stage: "integrator",
    title:
      "No unexpected extra security-policy headers appear in the final response",
    basis:
      "Integrator requirement: e.g. a report-only and enforcing CSP pair must both be intentional",
  },
};

/**
 * Header registry: maps the HelmetOptions key to the wire header it owns and
 * its default-on status. Sourced from each middleware's public interface.
 */
export type PolicyEntry = {
  optionKey: string;
  headerName: string;
  defaultEnabled: boolean;
};

export const POLICY_REGISTRY: readonly PolicyEntry[] = [
  {
    optionKey: "contentSecurityPolicy",
    headerName: "Content-Security-Policy",
    defaultEnabled: true,
  },
  {
    optionKey: "crossOriginEmbedderPolicy",
    headerName: "Cross-Origin-Embedder-Policy",
    defaultEnabled: false,
  },
  {
    optionKey: "crossOriginOpenerPolicy",
    headerName: "Cross-Origin-Opener-Policy",
    defaultEnabled: true,
  },
  {
    optionKey: "crossOriginResourcePolicy",
    headerName: "Cross-Origin-Resource-Policy",
    defaultEnabled: true,
  },
  {
    optionKey: "originAgentCluster",
    headerName: "Origin-Agent-Cluster",
    defaultEnabled: true,
  },
  {
    optionKey: "referrerPolicy",
    headerName: "Referrer-Policy",
    defaultEnabled: true,
  },
  {
    optionKey: "strictTransportSecurity",
    headerName: "Strict-Transport-Security",
    defaultEnabled: true,
  },
  {
    optionKey: "xContentTypeOptions",
    headerName: "X-Content-Type-Options",
    defaultEnabled: true,
  },
  {
    optionKey: "xDnsPrefetchControl",
    headerName: "X-DNS-Prefetch-Control",
    defaultEnabled: true,
  },
  {
    optionKey: "xDownloadOptions",
    headerName: "X-Download-Options",
    defaultEnabled: true,
  },
  {
    optionKey: "xFrameOptions",
    headerName: "X-Frame-Options",
    defaultEnabled: true,
  },
  {
    optionKey: "xPermittedCrossDomainPolicies",
    headerName: "X-Permitted-Cross-Domain-Policies",
    defaultEnabled: true,
  },
  { optionKey: "xPoweredBy", headerName: "X-Powered-By", defaultEnabled: true },
  {
    optionKey: "xXssProtection",
    headerName: "X-XSS-Protection",
    defaultEnabled: true,
  },
];

export const CSP_REPORT_ONLY_HEADER = "Content-Security-Policy-Report-Only";
export const CSP_ENFORCING_HEADER = "Content-Security-Policy";

/** Documented default CSP directives, in serialization order (README). */
export const DEFAULT_CSP =
  "default-src 'self';base-uri 'self';font-src 'self' https: data:;form-action 'self';" +
  "frame-ancestors 'self';img-src 'self' data:;object-src 'none';script-src 'self';" +
  "script-src-attr 'none';style-src 'self' https: 'unsafe-inline';upgrade-insecure-requests";

/** Header values an enabled policy with default/known options must produce. */
export const STATIC_DEFAULTS: Record<string, string> = {
  "Content-Security-Policy": DEFAULT_CSP,
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Origin-Agent-Cluster": "?1",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "X-DNS-Prefetch-Control": "off",
  "X-Download-Options": "noopen",
  "X-Frame-Options": "SAMEORIGIN",
  "X-Permitted-Cross-Domain-Policies": "none",
  "X-XSS-Protection": "0",
};

export type SerializedConfig = {
  [optionKey: string]: unknown;
};

export type OracleExpectation = {
  /** Headers the library stage must set, header name -> exact value. */
  libraryHeaders: Record<string, string>;
  /** Header names that must be absent after the library stage. */
  absentHeaders: string[];
  /** True when construction is expected to throw, with a message fragment. */
  buildError?: string;
};

/* ---------- Independent reimplementation of documented value rules ------ */

function cspOracle(
  cfg: unknown,
): { header: string; value: string } | { buildError: string } {
  if (cfg === false) return { header: CSP_ENFORCING_HEADER, value: "" };
  const opt = (cfg ?? {}) as {
    reportOnly?: boolean;
    useDefaults?: boolean;
    directives?: Record<string, unknown>;
  };
  const header = opt.reportOnly ? CSP_REPORT_ONLY_HEADER : CSP_ENFORCING_HEADER;

  // Serialized samples only carry string-array directives; dynamic functions
  // are represented by the marker "__FN__" and checked by dedicated invariants
  // (LC-05) rather than the static oracle.
  const useDefaults = opt.useDefaults !== false;
  const directives = new Map<string, string[]>();
  if (useDefaults) {
    for (const part of DEFAULT_CSP.split(";")) {
      const [name, ...rest] = part.trim().split(" ");
      if (name !== undefined) directives.set(name, rest);
    }
  }
  for (const [rawName, rawValue] of Object.entries(opt.directives ?? {})) {
    const name = rawName.replace(/[A-Z]/g, (m) => "-" + m.toLowerCase());
    if (rawValue === null) {
      directives.delete(name);
      continue;
    }
    if (typeof rawValue === "string") {
      directives.set(name, [rawValue]);
    } else if (Array.isArray(rawValue)) {
      if (rawValue.includes("__FN__")) {
        return { header, value: "__DYNAMIC__" };
      }
      directives.set(name, rawValue as string[]);
    }
  }
  if (directives.size === 0) {
    return { buildError: "Content-Security-Policy has no directives" };
  }
  if (!directives.has("default-src")) {
    return { buildError: "needs a default-src" };
  }
  const value = [...directives]
    .map(([name, vals]) => (vals.length ? `${name} ${vals.join(" ")}` : name))
    .join(";");
  return { header, value };
}

function hstsOracle(cfg: unknown): { buildError?: string; value?: string } {
  if (cfg === false) return {};
  const opt = (cfg ?? {}) as {
    maxAge?: number;
    includeSubDomains?: boolean;
    preload?: boolean;
  };
  if ("maxage" in opt) return { buildError: "unsupported property, `maxage`" };
  if ("includeSubdomains" in opt)
    return { buildError: "should use `includeSubDomains`" };
  const maxAge = opt.maxAge ?? 31536000;
  if (typeof maxAge !== "number" || maxAge < 0 || !Number.isFinite(maxAge)) {
    return { buildError: "is not a valid value for maxAge" };
  }
  const parts = [`max-age=${Math.floor(maxAge)}`];
  if (opt.includeSubDomains !== false) parts.push("includeSubDomains");
  if (opt.preload) parts.push("preload");
  return { value: parts.join("; ") };
}

const ENUM_DOMAINS: Record<string, ReadonlySet<string>> = {
  crossOriginEmbedderPolicy: new Set([
    "require-corp",
    "credentialless",
    "unsafe-none",
  ]),
  crossOriginOpenerPolicy: new Set([
    "same-origin",
    "same-origin-allow-popups",
    "noopener-allow-popups",
    "unsafe-none",
  ]),
  crossOriginResourcePolicy: new Set([
    "same-origin",
    "same-site",
    "cross-origin",
  ]),
  xPermittedCrossDomainPolicies: new Set([
    "none",
    "master-only",
    "by-content-type",
    "all",
  ]),
};

/**
 * Predict the library result from a serialized config. This is the contract
 * oracle: the harness compares actual library-stage headers against it.
 */
export function predict(config: SerializedConfig): OracleExpectation {
  const libraryHeaders: Record<string, string> = {};
  const absentHeaders: string[] = [];
  const expectation: OracleExpectation = { libraryHeaders, absentHeaders };

  const setHeader = (name: string, value: string) => {
    libraryHeaders[name.toLowerCase()] = value;
  };
  const setAbsent = (name: string) => absentHeaders.push(name.toLowerCase());

  for (const entry of POLICY_REGISTRY) {
    const raw = config[entry.optionKey];
    const enabled = raw === undefined ? entry.defaultEnabled : raw !== false;

    if (!enabled) {
      setAbsent(entry.headerName);
      if (entry.optionKey === "contentSecurityPolicy") {
        setAbsent(CSP_REPORT_ONLY_HEADER);
      }
      continue;
    }

    switch (entry.optionKey) {
      case "contentSecurityPolicy": {
        const r = cspOracle(raw);
        if ("buildError" in r) {
          expectation.buildError = r.buildError;
          return expectation;
        }
        if (r.value === "__DYNAMIC__") {
          // Value checked per request by LC-05; header presence still fixed.
          setHeader(r.header, "__DYNAMIC__");
          setAbsent(
            r.header === CSP_ENFORCING_HEADER
              ? CSP_REPORT_ONLY_HEADER
              : CSP_ENFORCING_HEADER,
          );
        } else {
          setHeader(r.header, r.value);
          setAbsent(
            r.header === CSP_ENFORCING_HEADER
              ? CSP_REPORT_ONLY_HEADER
              : CSP_ENFORCING_HEADER,
          );
        }
        break;
      }
      case "strictTransportSecurity": {
        const r = hstsOracle(raw);
        if (r.buildError) {
          expectation.buildError = r.buildError;
          return expectation;
        }
        if (r.value !== undefined) setHeader(entry.headerName, r.value);
        break;
      }
      case "crossOriginEmbedderPolicy":
      case "crossOriginOpenerPolicy":
      case "crossOriginResourcePolicy":
      case "xPermittedCrossDomainPolicies": {
        const opt = (raw ?? {}) as {
          policy?: string;
          permittedPolicies?: string;
        };
        const value = opt.policy ?? opt.permittedPolicies;
        const domain = ENUM_DOMAINS[entry.optionKey];
        if (value !== undefined) {
          if (!domain?.has(value)) {
            expectation.buildError = "does not support";
            return expectation;
          }
          setHeader(entry.headerName, value);
        } else {
          const fallback = STATIC_DEFAULTS[entry.headerName];
          if (fallback !== undefined) setHeader(entry.headerName, fallback);
        }
        break;
      }
      case "referrerPolicy": {
        const opt = (raw ?? {}) as { policy?: string | string[] };
        if (opt.policy === undefined) {
          setHeader(entry.headerName, "no-referrer");
        } else if (Array.isArray(opt.policy)) {
          setHeader(entry.headerName, opt.policy.join(","));
        } else {
          setHeader(entry.headerName, opt.policy);
        }
        break;
      }
      case "xFrameOptions": {
        const opt = (raw ?? {}) as { action?: string };
        setHeader(entry.headerName, (opt.action ?? "sameorigin").toUpperCase());
        break;
      }
      case "xDnsPrefetchControl": {
        const opt = (raw ?? {}) as { allow?: boolean };
        setHeader(entry.headerName, opt.allow ? "on" : "off");
        break;
      }
      case "originAgentCluster":
      case "xContentTypeOptions":
      case "xDownloadOptions":
      case "xXssProtection": {
        const fallback = STATIC_DEFAULTS[entry.headerName];
        if (fallback !== undefined) setHeader(entry.headerName, fallback);
        break;
      }
      case "xPoweredBy":
        // Removal policy. This case only runs while enabled (a disabled
        // policy is handled above), so the library guarantees the header is
        // gone after its stage. A disabled X-Powered-By middleware makes no
        // promise about a header the integrator set, and is never flagged.
        setAbsent(entry.headerName);
        break;
    }
  }

  return expectation;
}
