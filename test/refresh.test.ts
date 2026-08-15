import { describe, expect, it } from 'vitest';
import { ConfigurationError, KeyMaterialConflictError, KeyRetireWindow } from '../src/index.js';
import type { PublishedKey, RefreshableOptions } from '../src/index.js';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const START = 1_000_000;

function material(label: string): string {
  return ['material', label, 'v1'].join('-');
}

function key(kid: string, label = kid): PublishedKey {
  return { kid, material: material(label) };
}

/** Lets a pending fetch settle before the test inspects or releases it. */
function tick(): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, 0);
  });
}

interface Issuer {
  readonly window: KeyRetireWindow;
  /** How many times the fetcher has actually been called. */
  calls(): number;
  now(): number;
  advance(by: number): void;
  publish(keys: readonly PublishedKey[]): void;
  fail(error: Error | null): void;
  /** Holds the next fetch open until release is called. */
  hold(): void;
  release(): void;
}

type IssuerOverrides = Partial<Omit<RefreshableOptions<PublishedKey>, 'clock' | 'fetchPublishedKeys'>>;

function issuer(overrides: IssuerOverrides = {}): Issuer {
  let clock = START;
  let calls = 0;
  let published: readonly PublishedKey[] = [];
  let failure: Error | null = null;
  let holding = false;
  let releaseHeld: (() => void) | null = null;

  const fetchPublishedKeys = async (): Promise<readonly PublishedKey[]> => {
    calls += 1;
    if (holding) {
      await new Promise<void>((resolve) => {
        releaseHeld = resolve;
      });
    }
    if (failure !== null) {
      throw failure;
    }
    return published;
  };

  const window = new KeyRetireWindow({
    maxTokenLifetimeMs: HOUR,
    clockSkewMs: 2 * MINUTE,
    expectedRotationOverlapMs: 10 * MINUTE,
    negativeCacheTtlMs: 30_000,
    minRefreshIntervalMs: 5_000,
    ...overrides,
    clock: () => clock,
    fetchPublishedKeys,
  });

  return {
    window,
    calls: () => calls,
    now: () => clock,
    advance: (by: number) => {
      clock += by;
    },
    publish: (keys: readonly PublishedKey[]) => {
      published = keys;
    },
    fail: (error: Error | null) => {
      failure = error;
    },
    hold: () => {
      holding = true;
    },
    release: () => {
      holding = false;
      releaseHeld?.();
      releaseHeld = null;
    },
  };
}

// ---------------------------------------------------------------------------
// The refresh gate is driven by an unverified header string
// ---------------------------------------------------------------------------

describe('refresh on unknown key id', () => {
  it('fetches once for a key the issuer published after the last refresh', async () => {
    const it0 = issuer();
    it0.publish([key('k1')]);
    const resolved = await it0.window.resolveWithRefresh('k1');
    expect(resolved.outcome).toBe('usable');
    expect(it0.calls()).toBe(1);
  });

  it('does not fetch for a key it already holds', async () => {
    const it0 = issuer();
    it0.window.applyPublishedSet([key('k1')]);
    await it0.window.resolveWithRefresh('k1');
    expect(it0.calls()).toBe(0);
  });

  it('does not fetch for a key that is retiring but still usable', async () => {
    const it0 = issuer();
    it0.window.applyPublishedSet([key('k1')]);
    it0.window.applyPublishedSet([]);
    const resolved = await it0.window.resolveWithRefresh('k1');
    expect(resolved.outcome).toBe('usable');
    expect(it0.calls()).toBe(0);
  });

  it('does not fetch for a distrusted key id, however often it is replayed', async () => {
    // Without this, replaying one revoked token in a loop is a free way to
    // point traffic at the issuer.
    const it0 = issuer();
    it0.window.distrust('stolen', { reason: 'leaked' });
    for (let attempt = 0; attempt < 50; attempt += 1) {
      const resolved = await it0.window.resolveWithRefresh('stolen');
      expect(resolved.outcome).toBe('distrusted');
    }
    expect(it0.calls()).toBe(0);
    const advice = it0.window.adviseRefresh('stolen');
    expect(advice.action).toBe('suppress');
    if (advice.action === 'suppress') {
      expect(advice.cause).toBe('already-resolved');
    }
  });

  it('does not fetch for a key id that already finished retiring', async () => {
    const it0 = issuer();
    it0.window.applyPublishedSet([key('k1')]);
    it0.window.applyPublishedSet([]);
    it0.advance(HOUR + 3 * MINUTE);
    const resolved = await it0.window.resolveWithRefresh('k1');
    expect(resolved.outcome).toBe('retired');
    expect(it0.calls()).toBe(0);
  });

  it('does not fetch for a key id that cannot be used as an identifier', async () => {
    const it0 = issuer();
    const resolved = await it0.window.resolveWithRefresh('x'.repeat(1_000));
    expect(resolved.outcome).toBe('unknown');
    expect(it0.calls()).toBe(0);
    expect(it0.window.stats().negativeCacheEntries).toBe(0);
    const advice = it0.window.adviseRefresh('');
    expect(advice.action).toBe('suppress');
    if (advice.action === 'suppress') {
      expect(advice.cause).toBe('unusable-key-id');
    }
  });

  it('returns lifetime-exceeded without going anywhere near the issuer', async () => {
    const it0 = issuer();
    it0.window.applyPublishedSet([key('k1')]);
    const resolved = await it0.window.resolveWithRefresh('k1', {
      tokenExpiresAt: it0.now() + 10 * HOUR,
    });
    expect(resolved.outcome).toBe('lifetime-exceeded');
    expect(it0.calls()).toBe(0);
  });
});

describe('negative caching', () => {
  it('remembers that a refresh looked and did not find the key', async () => {
    const it0 = issuer({ minRefreshIntervalMs: 0 });
    it0.publish([key('k1')]);
    const first = await it0.window.resolveWithRefresh('ghost');
    expect(first.outcome).toBe('unknown');
    expect(it0.calls()).toBe(1);
    expect(it0.window.stats().negativeCacheEntries).toBe(1);

    const advice = it0.window.adviseRefresh('ghost');
    expect(advice.action).toBe('suppress');
    if (advice.action === 'suppress') {
      expect(advice.cause).toBe('negative-cache');
      expect(advice.retryAfterMs).toBe(30_000);
      expect(advice.reason).toMatch(/rotation overlap/);
    }

    await it0.window.resolveWithRefresh('ghost');
    expect(it0.calls()).toBe(1);
  });

  it('expires the negative entry well before the rotation overlap ends', async () => {
    // The whole reason the duration is bounded: the new key is published
    // before the issuer signs with it, so a probe landing in that gap
    // correctly finds nothing and must be retried in time.
    const it0 = issuer({ minRefreshIntervalMs: 0 });
    it0.publish([key('old')]);
    await it0.window.resolveWithRefresh('new');
    expect(it0.window.adviseRefresh('new').action).toBe('suppress');

    it0.advance(30_000);
    expect(it0.window.adviseRefresh('new').action).toBe('refresh');
    expect(it0.now() - START).toBeLessThan(10 * MINUTE);

    it0.publish([key('old'), key('new')]);
    const resolved = await it0.window.resolveWithRefresh('new');
    expect(resolved.outcome).toBe('usable');
    expect(it0.calls()).toBe(2);
  });

  it('drops the negative entry as soon as the key turns up in a keyset', async () => {
    const it0 = issuer({ minRefreshIntervalMs: 0 });
    it0.publish([key('k1')]);
    await it0.window.resolveWithRefresh('k2');
    expect(it0.window.stats().negativeCacheEntries).toBe(1);
    it0.window.applyPublishedSet([key('k1'), key('k2')]);
    expect(it0.window.stats().negativeCacheEntries).toBe(0);
  });

  it('sweeps expired negative entries during a reconcile', async () => {
    const it0 = issuer({ minRefreshIntervalMs: 0 });
    await it0.window.resolveWithRefresh('ghost');
    expect(it0.window.stats().negativeCacheEntries).toBe(1);
    it0.advance(30_000);
    it0.window.applyPublishedSet([]);
    expect(it0.window.stats().negativeCacheEntries).toBe(0);
  });

  it('bounds the negative cache so a flood of distinct key ids cannot grow it', async () => {
    const it0 = issuer({ minRefreshIntervalMs: 0, maxNegativeCacheEntries: 2 });
    for (let index = 0; index < 20; index += 1) {
      await it0.window.resolveWithRefresh(`ghost-${index}`);
    }
    expect(it0.window.stats().negativeCacheEntries).toBeLessThanOrEqual(2);
  });

  it('does not record absence when the fetch itself failed', async () => {
    // A timeout says nothing about the issuer's keyset. Recording it as
    // absence would keep the key failing for the whole negative duration
    // after the issuer recovered.
    const it0 = issuer();
    it0.fail(new Error('connect ETIMEDOUT'));
    const resolved = await it0.window.resolveWithRefresh('k1');
    expect(resolved.outcome).toBe('unknown');
    expect(resolved.reason).toMatch(/failed with Error: connect ETIMEDOUT/);
    expect(resolved.reason).toMatch(/not evidence of absence/);
    expect(it0.window.stats().negativeCacheEntries).toBe(0);
    expect(it0.window.stats().lastRefreshError).toMatch(/ETIMEDOUT/);
  });

  it('clears the recorded refresh error after a fetch succeeds', async () => {
    const it0 = issuer({ minRefreshIntervalMs: 0 });
    it0.fail(new Error('boom'));
    await it0.window.resolveWithRefresh('k1');
    expect(it0.window.stats().lastRefreshError).not.toBeNull();
    it0.fail(null);
    it0.publish([key('k1')]);
    await it0.window.resolveWithRefresh('k1');
    expect(it0.window.stats().lastRefreshError).toBeNull();
  });
});

describe('cooldown', () => {
  it('suppresses a second fetch inside the minimum interval', async () => {
    const it0 = issuer();
    it0.publish([key('k1')]);
    await it0.window.resolveWithRefresh('ghost-a');
    const advice = it0.window.adviseRefresh('ghost-b');
    expect(advice.action).toBe('suppress');
    if (advice.action === 'suppress') {
      expect(advice.cause).toBe('cooldown');
      expect(advice.retryAfterMs).toBe(5_000);
      expect(advice.reason).toMatch(/global rather than per key id/);
    }
  });

  it('turns a flood of distinct unknown key ids into exactly one fetch', async () => {
    const it0 = issuer();
    it0.publish([key('k1')]);
    for (let index = 0; index < 200; index += 1) {
      const resolved = await it0.window.resolveWithRefresh(`attack-${index}`);
      expect(resolved.outcome).toBe('unknown');
    }
    expect(it0.calls()).toBe(1);
  });

  it('starts the cooldown at the attempt, not at a successful result', async () => {
    // An issuer that is down is exactly when a retry storm does the most harm,
    // and a cooldown that only starts on success does not apply at all then.
    const it0 = issuer();
    it0.fail(new Error('503'));
    await it0.window.resolveWithRefresh('k1');
    const advice = it0.window.adviseRefresh('k2');
    expect(advice.action).toBe('suppress');
    if (advice.action === 'suppress') {
      expect(advice.cause).toBe('cooldown');
    }
    expect(it0.calls()).toBe(1);
  });

  it('allows a fetch again once the interval has elapsed', async () => {
    const it0 = issuer();
    it0.publish([key('k1')]);
    await it0.window.resolveWithRefresh('ghost-a');
    it0.advance(5_000);
    it0.publish([key('k1'), key('k2')]);
    const resolved = await it0.window.resolveWithRefresh('k2');
    expect(resolved.outcome).toBe('usable');
    expect(it0.calls()).toBe(2);
  });
});

describe('single flighting', () => {
  it('collapses concurrent misses on the same key id onto one fetch', async () => {
    const it0 = issuer();
    it0.publish([key('k1')]);
    it0.hold();

    const pending = [];
    for (let index = 0; index < 25; index += 1) {
      pending.push(it0.window.resolveWithRefresh('k1'));
    }
    await tick();
    expect(it0.window.stats().refreshInFlight).toBe(true);
    it0.release();

    const results = await Promise.all(pending);
    expect(it0.calls()).toBe(1);
    for (const result of results) {
      expect(result.outcome).toBe('usable');
    }
    expect(it0.window.stats().refreshInFlight).toBe(false);
  });

  it('returns the same promise to a caller that arrives during a refresh', async () => {
    const it0 = issuer();
    it0.hold();
    const first = it0.window.refresh();
    const second = it0.window.refresh();
    expect(first).toBe(second);
    await tick();
    it0.release();
    await first;
    expect(it0.calls()).toBe(1);
  });

  it('does not record absence from a fetch that was sent before the miss arrived', async () => {
    // The classic thundering herd fix quietly introduces this: the joined
    // fetch may predate the issuer publishing the key, and caching its result
    // as absence poisons exactly the key everyone is asking about mid rotation.
    const it0 = issuer();
    it0.publish([]);
    it0.hold();
    const inFlight = it0.window.refresh();
    await tick();

    it0.advance(2_000);
    const joined = it0.window.resolveWithRefresh('published-while-in-flight');
    it0.release();
    await inFlight;
    const resolved = await joined;

    expect(resolved.outcome).toBe('unknown');
    expect(it0.calls()).toBe(1);
    expect(it0.window.stats().negativeCacheEntries).toBe(0);
  });

  it('does record absence from a fetch it started itself', async () => {
    const it0 = issuer();
    it0.publish([key('k1')]);
    await it0.window.resolveWithRefresh('ghost');
    expect(it0.window.stats().negativeCacheEntries).toBe(1);
  });

  it('clears the in flight marker after a fetcher that throws synchronously', async () => {
    // An async method body runs synchronously up to its first await, so the
    // obvious cleanup ordering leaves a marker that never clears and a window
    // that can never refresh again.
    let clock = START;
    const window = new KeyRetireWindow({
      maxTokenLifetimeMs: HOUR,
      clockSkewMs: 0,
      expectedRotationOverlapMs: 10 * MINUTE,
      negativeCacheTtlMs: 30_000,
      minRefreshIntervalMs: 0,
      clock: () => clock,
      fetchPublishedKeys: () => {
        throw new Error('synchronous boom');
      },
    });

    await expect(window.refresh()).rejects.toThrow('synchronous boom');
    expect(window.stats().refreshInFlight).toBe(false);
    clock += 1_000;
    await expect(window.refresh()).rejects.toThrow('synchronous boom');
    expect(window.stats().refreshInFlight).toBe(false);
  });

  it('clears the in flight marker after a rejected fetch so the next one can run', async () => {
    const it0 = issuer({ minRefreshIntervalMs: 0 });
    it0.fail(new Error('first failure'));
    await expect(it0.window.refresh()).rejects.toThrow('first failure');
    expect(it0.window.stats().refreshInFlight).toBe(false);
    it0.fail(null);
    it0.publish([key('k1')]);
    await it0.window.refresh();
    expect(it0.window.resolve('k1').outcome).toBe('usable');
  });

  it('reports the start time of the refresh a caller would join', async () => {
    const it0 = issuer();
    it0.hold();
    const pending = it0.window.refresh();
    await tick();
    it0.advance(1_000);
    const advice = it0.window.adviseRefresh('anything');
    expect(advice.action).toBe('join');
    if (advice.action === 'join') {
      expect(advice.startedAt).toBe(START);
    }
    it0.release();
    await pending;
  });
});

describe('refresh failures that need a human', () => {
  it('propagates a key material conflict instead of answering unknown', async () => {
    const it0 = issuer();
    it0.window.applyPublishedSet([key('k1', 'original')]);
    it0.publish([key('k1', 'replacement')]);
    await expect(it0.window.resolveWithRefresh('k2')).rejects.toThrow(KeyMaterialConflictError);
    // The conflicting keyset changed nothing, so the key already held stands.
    expect(it0.window.resolve('k1').outcome).toBe('usable');
  });

  it('propagates a missing fetcher rather than reporting the key as unknown', async () => {
    let clock = START;
    const window = new KeyRetireWindow({
      maxTokenLifetimeMs: HOUR,
      clockSkewMs: 0,
      expectedRotationOverlapMs: 10 * MINUTE,
      negativeCacheTtlMs: 30_000,
      minRefreshIntervalMs: 0,
      clock: () => clock,
    });
    await expect(window.refresh()).rejects.toThrow(ConfigurationError);
    await expect(window.resolveWithRefresh('k1')).rejects.toThrow(/fetchPublishedKeys/);
    clock += 1;
  });

  it('turns a malformed issuer document into an unknown answer, not an exception', async () => {
    const it0 = issuer();
    it0.publish([{ kid: 'k1' } as unknown as PublishedKey]);
    const resolved = await it0.window.resolveWithRefresh('k1');
    expect(resolved.outcome).toBe('unknown');
    expect(it0.window.stats().lastRefreshError).toMatch(/material string/);
  });
});

describe('rotation end to end', () => {
  it('carries a token signed just before the cutover all the way through', async () => {
    const it0 = issuer({ minRefreshIntervalMs: 1_000 });
    it0.publish([key('signing-2023')]);
    await it0.window.refresh();

    // The issuer publishes the successor ahead of using it. A verifier that
    // sees the new key id in this gap must retry soon, not cache the miss.
    it0.advance(MINUTE);
    const probe = await it0.window.resolveWithRefresh('signing-2024');
    expect(probe.outcome).toBe('unknown');

    it0.advance(30_000);
    it0.publish([key('signing-2023'), key('signing-2024')]);
    const found = await it0.window.resolveWithRefresh('signing-2024');
    expect(found.outcome).toBe('usable');

    // A token is signed with the old key thirty seconds before it is withdrawn.
    it0.advance(30_000);
    const signedAt = it0.now();
    it0.advance(30_000);
    it0.publish([key('signing-2024')]);
    await it0.window.refresh();

    // Fifty five minutes later the old token is still inside its own lifetime.
    it0.advance(55 * MINUTE);
    const late = it0.window.resolve('signing-2023', { tokenExpiresAt: signedAt + HOUR });
    expect(late.outcome).toBe('usable');

    // And the moment the old key is found compromised, it stops immediately.
    it0.window.distrust('signing-2023', { reason: 'exported from a backup' });
    expect(it0.window.resolve('signing-2023', { tokenExpiresAt: signedAt + HOUR }).outcome).toBe('distrusted');
    expect(it0.window.resolve('signing-2024').outcome).toBe('usable');
  });
});
