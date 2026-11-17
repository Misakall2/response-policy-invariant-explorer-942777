/**
 * Sample data model.
 *
 * A sample is one middleware configuration exercised by an interleaved batch
 * of requests. Everything needed to replay it is serializable except the
 * explicitly tagged dynamic directive functions and named sabotage middlewares,
 * which are reconstructed by the factory module from stable markers.
 */

export type RequestSpec = {
  /** Stable id used both for deterministic tokens and trace correlation. */
  id: string;
  method: string;
  path: string;
  headers: Record<string, string>;
};

export type MiddlewareStage = "pre" | "post";

export type MiddlewareSpec = {
  stage: MiddlewareStage;
  /** Name resolvable by the middleware factory (saboteurs or plain helpers). */
  name: string;
  /** Stable per-sample ordering key inside the stage. */
  order: number;
};

/**
 * A dynamic directive is represented by a marker so configs stay JSON-able.
 * The factory turns it into a req/res function whose output is derived from
 * the run seed and the request id.
 */
export const DYNAMIC_DIRECTIVE_MARKER = "__FN__";

export type Sample = {
  id: string;
  category:
    | "default"
    | "custom"
    | "dynamic"
    | "disabled"
    | "report-only"
    | "invalid"
    | "sabotage"
    | "fuzz";
  /** Plain HelmetOptions; dynamic directives contain the marker. */
  config: Record<string, unknown>;
  requests: RequestSpec[];
  middlewares: MiddlewareSpec[];
  /**
   * "error-expected" samples assert LC-06 (construction must throw).
   * "timeout" samples include a hanging middleware to prove timeout vs error
   * are distinguishable.
   */
  expectation: "normal" | "error-expected" | "timeout";
  /** When expectation === "error-expected", message fragment to assert. */
  expectedErrorFragment?: string;
  /** Optional per-sample timeout override (ms). */
  timeoutMs?: number;
  notes?: string;
};

export type HeaderSnapshot = {
  /** Lower-cased header name -> array of raw field values. */
  [name: string]: string[];
};

export type StageTrace = {
  stage: "build" | "library" | "integrator";
  /** Headers observed at this checkpoint (raw, potentially multi-valued). */
  headers: HeaderSnapshot;
  /** Error reaching this stage, if the chain short-circuited. */
  error?: string;
  /** Number of next() invocations observed through the Helmet chain. */
  nextCount?: number;
};

export type RequestOutcome = {
  requestId: string;
  status: number;
  /** Distinct outcomes so timeout and exception never collapse. */
  result: "completed" | "timeout" | "error";
  error?: string;
  durationMs: number;
  /** Final wire headers as actually received (transport truth). */
  wireHeaders: HeaderSnapshot;
  stages: StageTrace[];
};

export type Violation = {
  invariantId: string;
  stage: string;
  requestId?: string;
  expected: unknown;
  actual: unknown;
  detail: string;
};

export type RunMetrics = {
  durationMs: number;
  peakRssBytes: number;
  /** Active process handles before vs after teardown (must return to baseline). */
  handlesBefore: number;
  handlesAfter: number;
  portLeftOpen: boolean;
  pendingTimersAfterTeardown: number;
  /** Hard wall-clock limit enforced per sample. */
  timeoutMs: number;
  /** Soft RSS ceiling; exceeding it is reported, not silently ignored. */
  memoryCeilingBytes: number;
  memoryExceeded: boolean;
};

export type SampleResult = {
  sampleId: string;
  category: string;
  outcome: "pass" | "fail" | "error" | "timeout" | "resource-violation";
  violations: Violation[];
  requestOutcomes: RequestOutcome[];
  metrics: RunMetrics;
  /** Deep JSON snapshot of the config before the run (for LC-07). */
  configBefore: string;
  configAfter: string;
  configMutated: boolean;
  /** Construction error when middleware building threw (LC-06). */
  buildError?: string;
};
