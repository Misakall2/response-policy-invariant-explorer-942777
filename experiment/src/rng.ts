/**
 * Deterministic pseudo-random generation with an explicit, fixable seed.
 *
 * Every random decision in the experiment (fuzzed configs, request matrix,
 * dynamic nonce material) goes through this module. Re-running with the same
 * seed reproduces byte-identical samples and reports.
 *
 * The generator is mulberry32 (public-domain), chosen because it is tiny,
 * dependency-free, and stable across platforms/Node versions — cryptographic
 * security is irrelevant for test-input generation.
 */
export class SeededRng {
  private state: number;
  readonly seed: number;

  constructor(seed: number) {
    if (!Number.isInteger(seed) || seed < 0 || seed > 0xffffffff) {
      throw new Error(
        `seed must be an unsigned 32-bit integer, got ${String(seed)}`,
      );
    }
    this.seed = seed;
    this.state = seed >>> 0;
  }

  /** Float in [0, 1). */
  next(): number {
    this.state = (this.state + 0x6d2b79f5) >>> 0;
    let t = this.state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  /** Uniform integer in [min, max] inclusive. */
  int(min: number, max: number): number {
    if (max < min) throw new Error("int(): max must be >= min");
    return min + Math.floor(this.next() * (max - min + 1));
  }

  pick<T>(items: readonly T[]): T {
    if (items.length === 0) throw new Error("pick(): empty items");
    const chosen = items[this.int(0, items.length - 1)];
    if (chosen === undefined) throw new Error("pick(): unreachable empty slot");
    return chosen;
  }

  /** Fisher–Yates shuffle; returns a new array, the input is untouched. */
  shuffle<T>(items: readonly T[]): T[] {
    const out = items.slice();
    for (let i = out.length - 1; i > 0; i--) {
      const j = this.int(0, i);
      const a = out[i];
      const b = out[j];
      if (a === undefined || b === undefined) continue;
      out[i] = b;
      out[j] = a;
    }
    return out;
  }

  /**
   * Deterministic per-request token, derived from the run seed and a stable
   * request id. Same (seed, id) always yields the same token, so dynamic
   * values are reproducible yet distinct across interleaved requests.
   */
  token(id: string, bytes = 16): string {
    const local = new SeededRng((this.seed ^ hashString(id)) >>> 0);
    const parts: string[] = [];
    for (let i = 0; i < bytes; i++) {
      parts.push(local.int(0, 255).toString(16).padStart(2, "0"));
    }
    return parts.join("");
  }
}

function hashString(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

export const DEFAULT_SEED = 0x5eed;
