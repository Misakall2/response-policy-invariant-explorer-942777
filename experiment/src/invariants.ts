/**
 * Invariant evaluation engine.
 *
 * Every check is bound to its declared provenance and stage (see contract.ts).
 * The engine consumes the HARNESS observations (raw header snapshots, errors,
 * next() counts, build errors, config snapshots) — it never inspects Helmet
 * internals or compares config objects in place of responses.
 *
 * Intentional policy disablement is encoded in the oracle's absentHeaders and
 * is asserted as compliant, so it can never be reported as a finding.
 */
import {
  CSP_ENFORCING_HEADER,
  CSP_REPORT_ONLY_HEADER,
  INVARIANTS,
  POLICY_REGISTRY,
  predict,
} from "./contract.js";
import type { RequestOutcome, Sample, Violation } from "./types.js";

function lowerCaseKeys(
  headers: Record<string, string>,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) out[k.toLowerCase()] = v;
  return out;
}

function findTrace(outcome: RequestOutcome, stage: "library" | "integrator") {
  return outcome.stages.find((s) => s.stage === stage);
}

function v(
  invariantId: string,
  stage: string,
  requestId: string | undefined,
  expected: unknown,
  actual: unknown,
  detail: string,
): Violation {
  return { invariantId, stage, requestId, expected, actual, detail };
}

export type Evaluation = {
  violations: Violation[];
  /** Per-invariant pass/skip tally for the report. */
  checks: Record<string, "pass" | "fail" | "skip">;
};

export function evaluateSample(
  sample: Sample,
  run: {
    buildError?: string;
    requestOutcomes: RequestOutcome[];
    configMutated: boolean;
  },
): Evaluation {
  const violations: Violation[] = [];
  const checks: Record<string, "pass" | "fail" | "skip"> = {};
  const mark = (id: string, ok: boolean) => {
    checks[id] = ok ? "pass" : "fail";
  };
  const oracle = predict(sample.config);
  const expectedLibrary = lowerCaseKeys(oracle.libraryHeaders);
  const expectedAbsent = new Set(
    oracle.absentHeaders.map((h) => h.toLowerCase()),
  );

  /* ----- LC-06: invalid configuration must fail at construction ---------- */
  if (sample.expectation === "error-expected") {
    const ok =
      run.buildError !== undefined &&
      run.buildError.includes(sample.expectedErrorFragment ?? "");
    mark("LC-06", ok);
    if (!ok) {
      violations.push(
        v(
          "LC-06",
          "build",
          undefined,
          `construction error containing ${JSON.stringify(sample.expectedErrorFragment)}`,
          run.buildError ?? "<no build error>",
          "Invalid configuration was not rejected at build time as the contract requires.",
        ),
      );
    }
    // No runtime responses exist for build failures; runtime checks skip.
    for (const id of [
      "LC-01",
      "LC-02",
      "LC-03",
      "LC-04",
      "LC-05",
      "LC-08",
      "LC-09",
      "IS-01",
      "IS-02",
      "IS-03",
      "IS-04",
    ]) {
      checks[id] = "skip";
    }
    mark("LC-07", !run.configMutated);
    if (run.configMutated) {
      violations.push(
        v(
          "LC-07",
          "build",
          undefined,
          "unchanged options object",
          "mutated",
          "The shared options object changed during construction.",
        ),
      );
    }
    return { violations, checks };
  }

  if (run.buildError !== undefined) {
    // Unexpected build failure for a sample meant to run.
    mark("LC-06", false);
    violations.push(
      v(
        "LC-06",
        "build",
        undefined,
        "successful construction",
        run.buildError,
        "A configuration expected to be valid threw during construction.",
      ),
    );
  } else {
    checks["LC-06"] = "skip";
  }

  /* ----- LC-07: shared config must not be mutated ------------------------ */
  mark("LC-07", !run.configMutated);
  if (run.configMutated) {
    violations.push(
      v(
        "LC-07",
        "build",
        undefined,
        "unchanged options object",
        "mutated",
        "The shared options object changed after serving requests.",
      ),
    );
  }

  const completed = run.requestOutcomes.filter((o) => o.result === "completed");
  const timedOut = run.requestOutcomes.filter((o) => o.result === "timeout");

  // Timeout/error samples assert harness distinguishability, not headers.
  if (sample.expectation === "timeout") {
    const ok = timedOut.length === run.requestOutcomes.length;
    mark("LC-08", ok);
    if (!ok) {
      violations.push(
        v(
          "LC-08",
          "library",
          undefined,
          "timeout outcome",
          run.requestOutcomes.map((o) => o.result),
          "Hanging middleware was not classified as a timeout distinct from errors.",
        ),
      );
    }
    for (const id of [
      "LC-01",
      "LC-02",
      "LC-03",
      "LC-04",
      "LC-05",
      "LC-09",
      "IS-01",
      "IS-02",
      "IS-03",
      "IS-04",
    ]) {
      checks[id] = "skip";
    }
    return { violations, checks };
  }

  let lc01 = true,
    lc02 = true,
    lc03 = true,
    lc04 = true,
    lc05 = true,
    lc08 = true,
    lc09 = true;
  let is01 = true,
    is02 = true,
    is03 = true,
    is04 = true;
  const dynamicNonces = new Map<string, Set<string>>();

  for (const outcome of completed) {
    const lib = findTrace(outcome, "library");
    const integ = findTrace(outcome, "integrator");
    if (!lib || !integ) {
      lc08 = false;
      violations.push(
        v(
          "LC-08",
          "library",
          outcome.requestId,
          "both checkpoints present",
          outcome.stages.map((s) => s.stage),
          "Chain did not traverse library and integrator stages exactly once.",
        ),
      );
      continue;
    }

    /* -- LC-08: exactly one next() through the Helmet chain -------------- */
    if (lib.nextCount !== 1) {
      lc08 = false;
      violations.push(
        v(
          "LC-08",
          "library",
          outcome.requestId,
          1,
          lib.nextCount ?? 0,
          "Helmet chain invoked its final callback more or fewer than once.",
        ),
      );
    }
    if (lib.error) {
      lc08 = false;
      violations.push(
        v(
          "LC-08",
          "library",
          outcome.requestId,
          "no library error",
          lib.error,
          "Helmet short-circuited with an error on a nominally valid config.",
        ),
      );
    }

    /* -- LC-02 / LC-03: presence/absence + exact values at library stage - */
    for (const [name, value] of Object.entries(expectedLibrary)) {
      const actual = lib.headers[name];
      if (actual === undefined) {
        lc02 = false;
        violations.push(
          v(
            "LC-02",
            "library",
            outcome.requestId,
            `header ${name} present`,
            "absent",
            `Enabled policy header ${name} was not emitted.`,
          ),
        );
        continue;
      }
      if (actual.length !== 1) {
        lc02 = false;
        violations.push(
          v(
            "LC-02",
            "library",
            outcome.requestId,
            `single ${name} field`,
            actual,
            `Library emitted ${actual.length} ${name} header fields.`,
          ),
        );
      }
      if (value !== "__DYNAMIC__" && actual[0] !== value) {
        lc03 = false;
        violations.push(
          v(
            "LC-03",
            "library",
            outcome.requestId,
            value,
            actual[0],
            `Library-stage ${name} does not match the contract oracle.`,
          ),
        );
      }
    }
    for (const name of expectedAbsent) {
      if (lib.headers[name] !== undefined) {
        // X-Powered-By is a removal-only policy: when its middleware is
        // deliberately disabled Helmet makes no promise about a header the
        // integrator's own code set. Intentional disablement is not a finding.
        if (name === "x-powered-by" && sample.config.xPoweredBy === false) {
          continue;
        }
        lc02 = false;
        violations.push(
          v(
            "LC-02",
            "library",
            outcome.requestId,
            `header ${name} absent`,
            lib.headers[name],
            `Disabled/non-applicable policy header ${name} was emitted anyway.`,
          ),
        );
      }
    }

    /* -- LC-01: default header set, exactly, for the default sample ------ */
    if (sample.category === "default") {
      const expectedDefaultNames = new Set(
        POLICY_REGISTRY.filter(
          (p) => p.defaultEnabled && p.optionKey !== "xPoweredBy",
        ).map((p) =>
          (p.optionKey === "contentSecurityPolicy"
            ? CSP_ENFORCING_HEADER
            : p.headerName
          ).toLowerCase(),
        ),
      );
      const actualNames = new Set(Object.keys(lib.headers));
      const missing = [...expectedDefaultNames].filter(
        (n) => !actualNames.has(n),
      );
      const extra = [...actualNames].filter(
        (n) => n !== "x-experiment-request-id" && !expectedDefaultNames.has(n),
      );
      if (missing.length || extra.length) {
        lc01 = false;
        violations.push(
          v(
            "LC-01",
            "library",
            outcome.requestId,
            [...expectedDefaultNames].sort(),
            [...actualNames].sort(),
            `Default header set mismatch (missing=${JSON.stringify(missing)}, extra=${JSON.stringify(extra)}).`,
          ),
        );
      }
    }

    /* -- LC-04: report-only header selection ----------------------------- */
    const cspOpt = sample.config.contentSecurityPolicy;
    if (
      cspOpt &&
      typeof cspOpt === "object" &&
      (cspOpt as { reportOnly?: boolean }).reportOnly
    ) {
      if (
        lib.headers[CSP_REPORT_ONLY_HEADER.toLowerCase()] === undefined ||
        lib.headers[CSP_ENFORCING_HEADER.toLowerCase()] !== undefined
      ) {
        lc04 = false;
        violations.push(
          v(
            "LC-04",
            "library",
            outcome.requestId,
            `only ${CSP_REPORT_ONLY_HEADER}`,
            Object.keys(lib.headers),
            "reportOnly did not select the report-only header exclusively.",
          ),
        );
      }
    }

    /* -- LC-05: dynamic per-request values, no cross-request leakage ----- */
    const cspHeaderName =
      lib.headers[CSP_REPORT_ONLY_HEADER.toLowerCase()] !== undefined
        ? CSP_REPORT_ONLY_HEADER.toLowerCase()
        : CSP_ENFORCING_HEADER.toLowerCase();
    const cspValue = lib.headers[cspHeaderName]?.[0];
    if (cspValue && cspValue.includes("'nonce-")) {
      const match = /'nonce-([a-f0-9]+)'/.exec(cspValue);
      const nonce = match?.[1] ?? cspValue;
      const bucket = dynamicNonces.get(outcome.requestId) ?? new Set<string>();
      bucket.add(nonce);
      dynamicNonces.set(outcome.requestId, bucket);
    }

    /* -- LC-09: x-powered-by removed at library boundary ----------------- */
    const poweredByEnabled =
      sample.config.xPoweredBy === undefined ||
      sample.config.xPoweredBy !== false;
    if (poweredByEnabled && lib.headers["x-powered-by"] !== undefined) {
      lc09 = false;
      violations.push(
        v(
          "LC-09",
          "library",
          outcome.requestId,
          "x-powered-by removed",
          lib.headers["x-powered-by"],
          "Pre-existing X-Powered-By survived the library stage.",
        ),
      );
    }

    /* ================= Integrator-stage (FINAL response) checks ========= */
    const enabledHeaderNames = new Set(
      Object.keys(expectedLibrary).filter(
        (n) => expectedLibrary[n] !== "__DYNAMIC__",
      ),
    );
    const dynamicHeaderNames = new Set(
      Object.entries(expectedLibrary)
        .filter(([, val]) => val === "__DYNAMIC__")
        .map(([n]) => n),
    );

    // IS-01: enabled headers survive to the final response.
    for (const name of [...enabledHeaderNames, ...dynamicHeaderNames]) {
      if (integ.headers[name] === undefined) {
        is01 = false;
        violations.push(
          v(
            "IS-01",
            "integrator",
            outcome.requestId,
            `final header ${name} present`,
            "absent",
            `A downstream middleware removed enabled policy header ${name}.`,
          ),
        );
      }
    }
    // Disabled policies remain absent and must NEVER be raised as findings.
    for (const name of expectedAbsent) {
      if (integ.headers[name] !== undefined && !dynamicHeaderNames.has(name)) {
        if (name === "x-powered-by" && sample.config.xPoweredBy === false) {
          continue;
        }
        // A report-only injection on an enforcing config IS an IS-04 case.
        is04 = false;
        violations.push(
          v(
            "IS-04",
            "integrator",
            outcome.requestId,
            `no unplanned ${name}`,
            integ.headers[name],
            `Unexpected extra policy header ${name} appeared in the final response.`,
          ),
        );
      }
    }

    // IS-02: single-valued policy headers in the final response.
    for (const [name, values] of Object.entries(integ.headers)) {
      if (
        POLICY_REGISTRY.some((p) => p.headerName.toLowerCase() === name) ||
        name === CSP_REPORT_ONLY_HEADER.toLowerCase()
      ) {
        if (values.length > 1) {
          is02 = false;
          violations.push(
            v(
              "IS-02",
              "integrator",
              outcome.requestId,
              `single ${name} field`,
              values,
              `Final response carries ${values.length} duplicate ${name} fields.`,
            ),
          );
        }
      }
    }

    // IS-03: final values equal what the library produced (no weakening).
    for (const name of enabledHeaderNames) {
      const finalValue = integ.headers[name]?.[0];
      const libraryValue = lib.headers[name]?.[0];
      if (finalValue !== undefined && finalValue !== libraryValue) {
        is03 = false;
        violations.push(
          v(
            "IS-03",
            "integrator",
            outcome.requestId,
            libraryValue,
            finalValue,
            `Downstream middleware overrode ${name}; the final value is not Helmet's output.`,
          ),
        );
      }
    }
    for (const name of dynamicHeaderNames) {
      const finalValue = integ.headers[name]?.[0];
      const libraryValue = lib.headers[name]?.[0];
      if (finalValue !== undefined && finalValue !== libraryValue) {
        is03 = false;
        violations.push(
          v(
            "IS-03",
            "integrator",
            outcome.requestId,
            libraryValue,
            finalValue,
            `Downstream middleware overrode dynamic header ${name}.`,
          ),
        );
      }
    }
  }

  /* -- LC-05 cross-request leakage: each request id keeps its own nonce --- */
  if (dynamicNonces.size > 0) {
    const allNonces = [...dynamicNonces.values()].flatMap((s) => [...s]);
    const unique = new Set(allNonces);
    if (unique.size !== allNonces.length) {
      lc05 = false;
      violations.push(
        v(
          "LC-05",
          "library",
          undefined,
          "distinct nonce per request",
          [...unique],
          "The same dynamic directive value was reused across different requests.",
        ),
      );
    }
    for (const [id, bucket] of dynamicNonces) {
      if (bucket.size !== 1) {
        lc05 = false;
        violations.push(
          v(
            "LC-05",
            "library",
            id,
            "one stable nonce within the request",
            [...bucket],
            "Dynamic value was inconsistent within a single request's snapshot.",
          ),
        );
      }
    }
  }

  for (const [id, ok] of Object.entries({
    "LC-01": lc01,
    "LC-02": lc02,
    "LC-03": lc03,
    "LC-04": lc04,
    "LC-05": lc05,
    "LC-08": lc08,
    "LC-09": lc09,
    "IS-01": is01,
    "IS-02": is02,
    "IS-03": is03,
    "IS-04": is04,
  })) {
    if (checks[id] === undefined) checks[id] = ok ? "pass" : "fail";
  }

  // Every documented invariant must resolve to pass/fail/skip for reporting.
  for (const id of Object.keys(INVARIANTS)) {
    if (checks[id] === undefined) checks[id] = "skip";
  }
  return { violations, checks };
}
