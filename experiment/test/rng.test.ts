import { test } from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_SEED, SeededRng } from "../src/rng.js";

test("SeededRng is deterministic for a fixed seed", () => {
  const a = new SeededRng(DEFAULT_SEED);
  const b = new SeededRng(DEFAULT_SEED);
  const seqA = Array.from({ length: 50 }, () => a.next());
  const seqB = Array.from({ length: 50 }, () => b.next());
  assert.deepEqual(seqA, seqB);
});

test("different seeds produce different streams", () => {
  const a = new SeededRng(1);
  const b = new SeededRng(2);
  assert.notDeepEqual(
    Array.from({ length: 20 }, () => a.next()),
    Array.from({ length: 20 }, () => b.next()),
  );
});

test("int() stays within bounds and is reproducible", () => {
  const rng = new SeededRng(7);
  for (let i = 0; i < 200; i++) {
    const n = rng.int(3, 9);
    assert.ok(n >= 3 && n <= 9 && Number.isInteger(n));
  }
  const again = new SeededRng(7);
  assert.equal(again.int(3, 9), new SeededRng(7).int(3, 9));
});

test("pick() only returns domain elements and shuffle does not mutate input", () => {
  const rng = new SeededRng(11);
  const domain = ["a", "b", "c", "d"];
  for (let i = 0; i < 50; i++) assert.ok(domain.includes(rng.pick(domain)));

  const input = [1, 2, 3, 4, 5];
  const snapshot = input.slice();
  const shuffled = new SeededRng(11).shuffle(input);
  assert.deepEqual(input, snapshot, "source array must not be mutated");
  assert.deepEqual(
    shuffled.sort((x, y) => x - y),
    snapshot,
  );
});

test("per-request tokens are stable per id but distinct across ids", () => {
  const rng = new SeededRng(DEFAULT_SEED);
  const t1a = rng.token("req-1");
  const t1b = new SeededRng(DEFAULT_SEED).token("req-1");
  const t2 = new SeededRng(DEFAULT_SEED).token("req-2");
  assert.equal(t1a, t1b, "same (seed,id) must reproduce");
  assert.notEqual(t1a, t2, "different ids must differ");
  assert.match(t1a, /^[0-9a-f]{32}$/);
});

test("invalid seeds are rejected", () => {
  assert.throws(() => new SeededRng(-1));
  assert.throws(() => new SeededRng(1.5));
  assert.throws(() => new SeededRng(0xffffffff + 1));
});
