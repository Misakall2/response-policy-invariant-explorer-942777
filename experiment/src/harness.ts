/**
 * In-process execution harness.
 *
 * Real requests go over the loopback HTTP stack (node:http client -> real
 * ServerResponse -> client), so observations are of the headers the
 * middleware actually produces — never of config objects.
 *
 * Per sample:
 *   - one shared middleware instance serves an INTERLEAVED batch of requests
 *     (all fired concurrently), which is what makes cross-request leakage and
 *     shared-config mutation observable;
 *   - header checkpoints are captured inside the live response at the library
 *     boundary and after every downstream middleware, preserving duplicate
 *     fields (res.getHeaders keeps array values);
 *   - timeout and thrown errors are reported as distinct outcomes;
 *   - wall-clock and RSS bounds are enforced/measured;
 *   - teardown closes the server, destroys every socket and agent, then
 *     proves no listening port, no leaked handles/timers remain.
 *
 * Each request starts from fresh state and is keyed by its stable id; a
 * response is verified to carry its own request id, so one sample can never
 * silently reuse another sample's successful response.
 */
import http, {
  type Agent,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { once } from "node:events";
import type { Socket } from "node:net";
import { buildChain } from "./factory.js";
import type { BuiltChain } from "./factory.js";
import type {
  HeaderSnapshot,
  RequestOutcome,
  RequestSpec,
  RunMetrics,
  Sample,
  SampleResult,
  StageTrace,
} from "./types.js";

export const DEFAULT_TIMEOUT_MS = 2000;
export const DEFAULT_MEMORY_CEILING_BYTES = 512 * 1024 * 1024;

function snapshot(res: ServerResponse): HeaderSnapshot {
  const out: HeaderSnapshot = {};
  for (const name of res.getHeaderNames()) {
    const value = res.getHeader(name);
    const values = Array.isArray(value)
      ? value.map(String)
      : [value === undefined ? "" : String(value)];
    out[name.toLowerCase()] = values;
  }
  return out;
}

function countActiveHandles(): { total: number; timers: number } {
  const handles = (
    process as unknown as {
      _getActiveHandles: () => { constructor: { name: string } }[];
    }
  )._getActiveHandles();
  return {
    total: handles.length,
    timers: handles.filter((h) => h.constructor.name === "Timeout").length,
  };
}

type RawRequestResult = {
  outcome: RequestOutcome;
  /** Final in-process checkpoint, used by the invariant engine. */
  integratorSnapshot?: HeaderSnapshot;
  librarySnapshot?: HeaderSnapshot;
  libraryError?: string;
  nextCount: number;
};

async function issueRequest(
  port: number,
  agent: Agent,
  reqSpec: RequestSpec,
  timeoutMs: number,
): Promise<{ status: number; headers: HeaderSnapshot; echoedId: string }> {
  return await new Promise((resolve, reject) => {
    const request = http.request(
      {
        host: "127.0.0.1",
        port,
        method: reqSpec.method,
        path: reqSpec.path,
        headers: { ...reqSpec.headers, "x-experiment-request-id": reqSpec.id },
        agent,
      },
      (res: IncomingMessage) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          const headers: HeaderSnapshot = {};
          for (let i = 0; i < res.rawHeaders.length; i += 2) {
            const rawName = res.rawHeaders[i];
            const rawValue = res.rawHeaders[i + 1];
            if (rawName === undefined || rawValue === undefined) continue;
            const name = rawName.toLowerCase();
            (headers[name] ??= []).push(rawValue);
          }
          resolve({
            status: res.statusCode ?? 0,
            headers,
            echoedId: res.headers["x-experiment-request-id"] as string,
          });
        });
      },
    );
    request.setTimeout(timeoutMs, () => {
      request.destroy(new Error("EXPERIMENT_TIMEOUT"));
    });
    request.on("error", reject);
    request.end();
  });
}

export type HarnessRun = {
  result: SampleResult;
  chain?: BuiltChain;
  buildError?: string;
};

/**
 * Execute one sample. Never throws: construction failures, runtime errors and
 * timeouts are encoded in the structured result.
 */
export async function runSample(
  sample: Sample,
  seed: number,
  opts: { timeoutMs?: number; memoryCeilingBytes?: number } = {},
): Promise<HarnessRun> {
  const timeoutMs = sample.timeoutMs ?? opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const memoryCeilingBytes =
    opts.memoryCeilingBytes ?? DEFAULT_MEMORY_CEILING_BYTES;
  const started = performance.now();
  const handlesBefore = countActiveHandles();
  let peakRss = process.memoryUsage().rss;
  const rssSampler = setInterval(() => {
    peakRss = Math.max(peakRss, process.memoryUsage().rss);
  }, 25);
  if (typeof rssSampler.unref === "function") rssSampler.unref();

  const configBefore = JSON.stringify(sample.config);

  let chain: BuiltChain | undefined;
  let buildError: string | undefined;
  try {
    chain = buildChain(sample, seed);
  } catch (err) {
    buildError = err instanceof Error ? err.message : String(err);
  }

  const requestOutcomes: RequestOutcome[] = [];
  const perRequestCheckpoints: {
    requestId: string;
    library?: HeaderSnapshot;
    integrator?: HeaderSnapshot;
    libraryError?: string;
    nextCount: number;
  }[] = [];

  const server: Server | undefined = buildError
    ? undefined
    : http.createServer((req, res) => {
        const requestId = String(req.headers["x-experiment-request-id"]);
        res.setHeader("X-Experiment-Request-Id", requestId);
        // Realistic pre-existing header: gives LC-09 something to remove.
        res.setHeader("X-Powered-By", "Upstream-Test/1.0");

        const checkpoints: StageTrace[] = [];
        let nextCount = 0;
        const record: RawRequestResult = {
          outcome: {
            requestId,
            status: 0,
            result: "completed",
            durationMs: 0,
            wireHeaders: {},
            stages: checkpoints,
          },
          nextCount: 0,
        };

        const fail = (err: unknown, stage: StageTrace["stage"]) => {
          const message = err instanceof Error ? err.message : String(err);
          checkpoints.push({ stage, headers: snapshot(res), error: message });
          record.outcome.result = "error";
          record.outcome.error = message;
          res.statusCode = 500;
          res.end(`error:${message}`);
        };

        const runPost = () => {
          let i = 0;
          const step = (err?: unknown): void => {
            if (err) {
              fail(err, "integrator");
              return;
            }
            if (!chain) return;
            const fn = chain.post[i++];
            if (!fn) {
              const integrator = snapshot(res);
              checkpoints.push({
                stage: "integrator",
                headers: integrator,
                nextCount,
              });
              record.integratorSnapshot = integrator;
              res.statusCode = 200;
              res.end("ok");
              return;
            }
            try {
              fn(req as never, res as never, step);
            } catch (err) {
              fail(err, "integrator");
            }
          };
          step();
        };

        const runPre = () => {
          let i = 0;
          const step = (err?: unknown): void => {
            if (err) {
              fail(err, "library");
              return;
            }
            if (!chain) return;
            const fn = chain.pre[i++];
            if (!fn) {
              // Library stage: invoke Helmet with an instrumented callback.
              try {
                chain.middleware(
                  req as IncomingMessage,
                  res as ServerResponse,
                  (helmetErr?: unknown) => {
                    nextCount++;
                    const library = snapshot(res);
                    checkpoints.push({
                      stage: "library",
                      headers: library,
                      error: helmetErr
                        ? helmetErr instanceof Error
                          ? helmetErr.message
                          : String(helmetErr)
                        : undefined,
                      nextCount,
                    });
                    record.librarySnapshot = library;
                    record.nextCount = nextCount;
                    if (helmetErr) {
                      record.libraryError =
                        helmetErr instanceof Error
                          ? helmetErr.message
                          : String(helmetErr);
                      fail(helmetErr, "library");
                      return;
                    }
                    runPost();
                  },
                );
              } catch (err) {
                fail(err, "library");
              }
              return;
            }
            try {
              fn(req as never, res as never, step);
            } catch (err) {
              fail(err, "library");
            }
          };
          step();
        };

        res.on("finish", () => {
          const t0 = (res as unknown as { locals?: { t0?: number } }).locals
            ?.t0;
          void t0;
          record.outcome.status = res.statusCode;
          record.outcome.stages = checkpoints;
          perRequestCheckpoints.push({
            requestId,
            library: record.librarySnapshot,
            integrator: record.integratorSnapshot,
            libraryError: record.libraryError,
            nextCount: record.nextCount,
          });
        });
        runPre();
      });

  const sockets = new Set<Socket>();
  server?.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });

  let portLeftOpen = false;
  let port = 0;
  if (server) {
    await once(server.listen(0, "127.0.0.1"), "listening");
    const address = server.address();
    if (!address || typeof address === "string") {
      throw new Error("ephemeral port allocation failed");
    }
    port = address.port;
  }

  const clientAgent = new http.Agent({ keepAlive: false });

  if (!buildError) {
    const settled = await Promise.allSettled(
      sample.requests.map((reqSpec) =>
        issueRequest(port, clientAgent, reqSpec, sample.timeoutMs ?? timeoutMs),
      ),
    );
    for (let i = 0; i < settled.length; i++) {
      const reqSpec = sample.requests[i];
      const entry = settled[i];
      if (!reqSpec || !entry) continue;
      const tStart = started;
      if (entry.status === "rejected") {
        const reason = entry.reason;
        const message =
          reason instanceof Error ? reason.message : String(reason);
        const isTimeout = message.includes("EXPERIMENT_TIMEOUT");
        requestOutcomes.push({
          requestId: reqSpec.id,
          status: 0,
          result: isTimeout ? "timeout" : "error",
          error: isTimeout ? "request exceeded sample timeout" : message,
          durationMs: performance.now() - tStart,
          wireHeaders: {},
          stages: [],
        });
      } else {
        const { status, headers, echoedId } = entry.value;
        // A 5xx status means the middleware chain short-circuited with an
        // error. Transport succeeded, but the semantic result is "error",
        // which must stay distinct from both "completed" and "timeout".
        const chainFailed = status >= 500;
        const mismatched = echoedId !== reqSpec.id;
        requestOutcomes.push({
          requestId: reqSpec.id,
          status,
          result: chainFailed || mismatched ? "error" : "completed",
          error: chainFailed
            ? "middleware chain returned 5xx (error short-circuit)"
            : mismatched
              ? `response/request mismatch: got id ${echoedId}`
              : undefined,
          durationMs: performance.now() - tStart,
          wireHeaders: headers,
          stages: [],
        });
      }
    }
  }

  // Deterministic teardown: stop accepting, destroy every live socket,
  // shut the client agent, then prove the cleanup actually happened.
  if (server) {
    await new Promise<void>((resolve) => {
      server.close(() => {
        resolve();
      });
      for (const socket of sockets) socket.destroy();
      // Force-close in case the hanging request keeps the server alive.
      setImmediate(() => {
        for (const socket of sockets) socket.destroy();
        resolve();
      });
    });
    portLeftOpen = server.listening;
  }
  clientAgent.destroy();
  clearInterval(rssSampler);
  // Let destroyed sockets/timers settle before the leak census.
  await new Promise((r) => setTimeout(r, 50));
  const handlesAfter = countActiveHandles();
  peakRss = Math.max(peakRss, process.memoryUsage().rss);

  // Re-attach checkpoint traces to their outcomes by request id.
  for (const outcome of requestOutcomes) {
    const cp = perRequestCheckpoints.find(
      (c) => c.requestId === outcome.requestId,
    );
    if (cp) {
      outcome.stages = [
        ...(cp.library
          ? [
              {
                stage: "library" as const,
                headers: cp.library,
                nextCount: cp.nextCount,
                error: cp.libraryError,
              },
            ]
          : []),
        ...(cp.integrator
          ? [{ stage: "integrator" as const, headers: cp.integrator }]
          : []),
      ];
    }
  }

  const configAfter = JSON.stringify(sample.config);
  const configMutated = configBefore !== configAfter;

  const metrics: RunMetrics = {
    durationMs: performance.now() - started,
    peakRssBytes: peakRss,
    handlesBefore: handlesBefore.total,
    handlesAfter: handlesAfter.total,
    portLeftOpen,
    pendingTimersAfterTeardown: handlesAfter.timers,
    timeoutMs,
    memoryCeilingBytes,
    memoryExceeded: peakRss > memoryCeilingBytes,
  };

  return {
    result: {
      sampleId: sample.id,
      category: sample.category,
      outcome: "pass",
      violations: [],
      requestOutcomes,
      metrics,
      configBefore,
      configAfter,
      configMutated,
      buildError,
    },
    chain,
    buildError,
  };
}
