# Replay artifacts

Each JSON file in this directory is a self-contained, sanitized minimal replay
of one failing sample.

Re-run it with:

```
node node_modules/tsx/dist/cli.mjs experiment/src/replay.ts replay/<sample-id>.json
```

The replay loader:
1. rebuilds the exact middleware chain from the serialized sample and seed
   (dynamic directive markers `__FN__` are reconstructed deterministically);
2. re-executes the requests in-process;
3. re-evaluates every invariant;
4. exits non-zero unless the recorded failure signature reproduces.

Sensitive/random material is redacted in the artifact; structural equality
(e.g. nonce distinctness) remains verifiable through stable placeholders.
