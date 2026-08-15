import { describe, expect, it } from 'vitest';
import {
  ClockError,
  ConfigurationError,
  DistrustCapacityError,
  KeyMaterialConflictError,
  KeyRetireWindow,
  KeySetFormatError,
  checkKeyId,
  describeKeyId,
} from '../src/index.js';
import type { PublishedKey, RefreshableOptions } from '../src/index.js';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

/** Key material is never a credential here, only an opaque identity string. */
function material(label: string): string {
  return ['material', label, 'v1'].join('-');
}

function key(kid: string, label = kid): PublishedKey {
  return { kid, material: material(label) };
}

/**
 * applyPublishedSet is typed for callers who have real keys. These tests feed
 * it what a misbehaving issuer actually sends, which is the whole point of the
 * runtime validation, so the type is set aside deliberately here.
 */
function malformed(value: unknown): readonly PublishedKey[] {
  return value as readonly PublishedKey[];
}

interface Harness {
  readonly window: KeyRetireWindow;
  now(): number;
  set(at: number): void;
  advance(by: number): void;
}

type HarnessOverrides = Partial<Omit<RefreshableOptions<PublishedKey>, 'clock'>>;

function harness(overrides: HarnessOverrides = {}, start = 1_000_000): Harness {
  let clock = start;
  const window = new KeyRetireWindow({
    maxTokenLifetimeMs: HOUR,
    clockSkewMs: 2 * MINUTE,
    expectedRotationOverlapMs: 10 * MINUTE,
    negativeCacheTtlMs: 30_000,
    minRefreshIntervalMs: 5_000,
    ...overrides,
    clock: () => clock,
  });
  return {
    window,
    now: () => clock,
    set: (at: number) => {
      clock = at;
    },
    advance: (by: number) => {
      clock += by;
    },
  };
}

// ---------------------------------------------------------------------------
// Configuration refuses policies that cannot be both safe and useful
// ---------------------------------------------------------------------------

describe('configuration', () => {
  const base = {
    maxTokenLifetimeMs: HOUR,
    clockSkewMs: 2 * MINUTE,
    expectedRotationOverlapMs: 10 * MINUTE,
    negativeCacheTtlMs: 30_000,
    minRefreshIntervalMs: 5_000,
  };

  it('refuses a missing options object rather than defaulting the retention policy', () => {
    // @ts-expect-error deliberately wrong call
    expect(() => new KeyRetireWindow(undefined)).toThrow(ConfigurationError);
  });

  it('refuses a non finite duration because it produces a horizon no clock passes', () => {
    expect(() => new KeyRetireWindow({ ...base, maxTokenLifetimeMs: Number.POSITIVE_INFINITY })).toThrow(
      /finite number of milliseconds/,
    );
    expect(() => new KeyRetireWindow({ ...base, clockSkewMs: Number.NaN })).toThrow(ConfigurationError);
  });

  it('refuses a fractional duration', () => {
    expect(() => new KeyRetireWindow({ ...base, negativeCacheTtlMs: 1500.5 })).toThrow(/whole number/);
  });

  it('refuses a zero token lifetime', () => {
    expect(() => new KeyRetireWindow({ ...base, maxTokenLifetimeMs: 0 })).toThrow(/at least 1 millisecond/);
  });

  it('accepts a zero clock skew but refuses a negative one', () => {
    expect(() => new KeyRetireWindow({ ...base, clockSkewMs: 0 })).not.toThrow();
    expect(() => new KeyRetireWindow({ ...base, clockSkewMs: -1 })).toThrow(/at least 0 milliseconds/);
  });

  it('refuses a duration past the ten year cap, which is almost always a unit mistake', () => {
    expect(() => new KeyRetireWindow({ ...base, maxTokenLifetimeMs: 400_000_000_000 })).toThrow(/ten years/);
  });

  it('defaults retention to the token lifetime plus the skew', () => {
    const window = new KeyRetireWindow(base);
    expect(window.retentionMs).toBe(HOUR + 2 * MINUTE);
  });

  it('refuses a retention shorter than the longest token the key could have signed', () => {
    expect(() => new KeyRetireWindow({ ...base, retentionMs: HOUR })).toThrow(
      /shorter than maxTokenLifetimeMs plus clockSkewMs/,
    );
  });

  it('accepts a retention longer than the floor', () => {
    const window = new KeyRetireWindow({ ...base, retentionMs: 3 * HOUR });
    expect(window.retentionMs).toBe(3 * HOUR);
  });

  it('refuses a negative cache that outlives the rotation overlap', () => {
    // This is the setting that turns one probe during a rotation into a
    // sustained outage on the new key.
    expect(() =>
      new KeyRetireWindow({ ...base, negativeCacheTtlMs: 10 * MINUTE, expectedRotationOverlapMs: 10 * MINUTE }),
    ).toThrow(/not shorter than expectedRotationOverlapMs/);
  });

  it('refuses a cooldown longer than the negative cache duration', () => {
    expect(() => new KeyRetireWindow({ ...base, minRefreshIntervalMs: 60_000, negativeCacheTtlMs: 30_000 })).toThrow(
      /longer than negativeCacheTtlMs/,
    );
  });

  it('refuses a non function clock and a zero capacity bound', () => {
    // @ts-expect-error deliberately wrong type
    expect(() => new KeyRetireWindow({ ...base, clock: 12 })).toThrow(/clock must be a function/);
    expect(() => new KeyRetireWindow({ ...base, maxKeyIdLength: 0 })).toThrow(/at least 1/);
  });

  it('refuses a clock that returns something that is not a timestamp', () => {
    const window = new KeyRetireWindow({ ...base, clock: () => Number.NaN });
    expect(() => window.resolve('anything')).toThrow(ClockError);
  });

  it('refuses a non finite now override', () => {
    const h = harness();
    expect(() => h.window.resolve('a', { now: Number.NaN })).toThrow(ClockError);
  });
});

// ---------------------------------------------------------------------------
// The bug: swapping the whole keyset on every refresh
// ---------------------------------------------------------------------------

describe('unpublished keys keep verifying for the rest of their tokens lifetimes', () => {
  it('keeps a key usable after the issuer stops publishing it', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1'), key('k2')]);

    // A token is signed with k1 thirty seconds before the rotation.
    h.advance(30_000);
    const rotationAt = h.now();
    h.window.applyPublishedSet([key('k2')]);

    // The naive resolver replaced its map and now reports an unknown key id.
    const resolved = h.window.resolve('k1');
    expect(resolved.outcome).toBe('usable');
    if (resolved.outcome === 'usable') {
      expect(resolved.state).toBe('retiring');
      expect(resolved.usableUntil).toBe(rotationAt + HOUR + 2 * MINUTE);
    }
  });

  it('is still usable fifty five minutes after the rotation', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    h.window.applyPublishedSet([]);
    h.advance(55 * MINUTE);
    expect(h.window.resolve('k1').outcome).toBe('usable');
  });

  it('retires exactly one millisecond after the horizon and not before', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    const report = h.window.applyPublishedSet([]);
    const horizon = report.enteredGrace[0]?.usableUntil ?? 0;
    expect(horizon).toBe(report.at + HOUR + 2 * MINUTE);

    h.set(horizon);
    expect(h.window.resolve('k1').outcome).toBe('usable');
    h.set(horizon + 1);
    const retired = h.window.resolve('k1');
    expect(retired.outcome).toBe('retired');
    if (retired.outcome === 'retired') {
      expect(retired.retiredAt).toBe(horizon);
      expect(retired.reason).toMatch(/finished retiring/);
    }
  });

  it('does not push the horizon forward on every poll while the key is missing', () => {
    // The naive fix writes usableUntil = now + retentionMs whenever it notices
    // the key is gone, so a poller running every minute keeps the key alive
    // forever. The horizon belongs to the moment the key left the set.
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    const first = h.window.applyPublishedSet([]);
    const horizon = first.enteredGrace[0]?.usableUntil ?? 0;

    for (let tick = 0; tick < 90; tick += 1) {
      h.advance(MINUTE);
      const report = h.window.applyPublishedSet([]);
      expect(report.enteredGrace).toHaveLength(0);
    }

    expect(h.now()).toBeGreaterThan(horizon);
    expect(h.window.resolve('k1').outcome).not.toBe('usable');
  });

  it('reports a key already in its grace window as stillInGrace, not as newly retiring', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    h.window.applyPublishedSet([]);
    h.advance(MINUTE);
    const report = h.window.applyPublishedSet([]);
    expect(report.stillInGrace).toEqual(['k1']);
    expect(report.enteredGrace).toEqual([]);
  });

  it('restores a key that reappears in the published set and clears its horizon', () => {
    // A CDN serving one stale shard drops a key from a single response. The
    // next response has it back, and it must go back to being fully published.
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    h.window.applyPublishedSet([]);
    h.advance(MINUTE);
    const report = h.window.applyPublishedSet([key('k1')]);
    expect(report.restored).toEqual(['k1']);
    const resolved = h.window.resolve('k1');
    expect(resolved.outcome).toBe('usable');
    if (resolved.outcome === 'usable') {
      expect(resolved.state).toBe('published');
      expect(resolved.usableUntil).toBeNull();
    }
  });

  it('puts everything in grace and warns when the issuer publishes an empty keyset', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1'), key('k2')]);
    const report = h.window.applyPublishedSet([]);
    expect(report.enteredGrace.map((entry) => entry.kid).sort()).toEqual(['k1', 'k2']);
    expect(report.warnings.join(' ')).toMatch(/empty keyset/);
    expect(h.window.resolve('k1').outcome).toBe('usable');
  });

  it('does not warn about an empty keyset when the window was empty too', () => {
    const h = harness();
    const report = h.window.applyPublishedSet([]);
    expect(report.warnings).toEqual([]);
  });

  it('sweeps a retired key only after the answer stops being useful', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    const report = h.window.applyPublishedSet([]);
    const horizon = report.enteredGrace[0]?.usableUntil ?? 0;

    h.set(horizon + 1);
    const kept = h.window.applyPublishedSet([]);
    expect(kept.swept).toEqual([]);
    expect(h.window.resolve('k1').outcome).toBe('retired');

    h.set(horizon + 30_001);
    const dropped = h.window.applyPublishedSet([]);
    expect(dropped.swept).toEqual(['k1']);
    expect(h.window.resolve('k1').outcome).toBe('unknown');
  });

  it('reports added and reaffirmed key ids separately', () => {
    const h = harness();
    const first = h.window.applyPublishedSet([key('k1')]);
    expect(first.added).toEqual(['k1']);
    expect(first.reaffirmed).toEqual([]);
    const second = h.window.applyPublishedSet([key('k1'), key('k2')]);
    expect(second.added).toEqual(['k2']);
    expect(second.reaffirmed).toEqual(['k1']);
  });
});

// ---------------------------------------------------------------------------
// Distrust is a different event with different retention
// ---------------------------------------------------------------------------

describe('distrust evicts immediately', () => {
  it('stops verifying in the same millisecond', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    expect(h.window.resolve('k1').outcome).toBe('usable');
    h.window.distrust('k1', { reason: 'private key found in a build log' });
    const resolved = h.window.resolve('k1');
    expect(resolved.outcome).toBe('distrusted');
    if (resolved.outcome === 'distrusted') {
      expect(resolved.distrustReason).toMatch(/build log/);
      expect(resolved.reason).toMatch(/including tokens it signed before/);
    }
  });

  it('rejects a token minted long before the distrust, which grace would have accepted', () => {
    // This is where widening a cache TTL to fix rotation goes wrong: the same
    // delay would apply here, and here it must be zero.
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    const signedAt = h.now();
    h.advance(MINUTE);
    h.window.distrust('k1');
    const resolved = h.window.resolve('k1', { tokenExpiresAt: signedAt + HOUR });
    expect(resolved.outcome).toBe('distrusted');
  });

  it('evicts a key that was already inside its grace window', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    h.window.applyPublishedSet([]);
    expect(h.window.resolve('k1').outcome).toBe('usable');
    const result = h.window.distrust('k1', { reason: 'compromise found after retirement started' });
    expect(result.previousState).toBe('retiring');
    expect(h.window.resolve('k1').outcome).toBe('distrusted');
  });

  it('clears the grace horizon so nothing downstream reads it as remaining life', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    h.window.applyPublishedSet([]);
    h.window.distrust('k1');
    const status = h.window.snapshot().find((entry) => entry.kid === 'k1');
    expect(status?.usableUntil).toBeNull();
    expect(status?.state).toBe('distrusted');
  });

  it('records a distrust for a key id it has never seen', () => {
    const h = harness();
    const result = h.window.distrust('never-fetched', { reason: 'disclosed by the issuer' });
    expect(result.previousState).toBeNull();
    expect(h.window.resolve('never-fetched').outcome).toBe('distrusted');
  });

  it('does not let the issuer republish a distrusted key back to life', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    h.window.distrust('k1', { reason: 'stolen' });
    const report = h.window.applyPublishedSet([key('k1'), key('k2')]);
    expect(report.refusedDistrustedRepublish).toEqual(['k1']);
    expect(report.warnings.join(' ')).toMatch(/remains distrusted/);
    expect(h.window.resolve('k1').outcome).toBe('distrusted');
    expect(h.window.resolve('k2').outcome).toBe('usable');
  });

  it('keeps the first distrust timestamp when the same key is distrusted twice', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    const first = h.window.distrust('k1', { reason: 'first report' });
    h.advance(HOUR);
    const second = h.window.distrust('k1', { reason: 'second report' });
    expect(second.alreadyDistrusted).toBe(true);
    expect(second.distrustedAt).toBe(first.distrustedAt);
    expect(second.reason).toBe('first report');
  });

  it('does not count a repeated distrust against the capacity bound', () => {
    const h = harness({ maxDistrustedKeys: 1 });
    h.window.distrust('k1');
    h.window.distrust('k1');
    expect(h.window.stats().distrusted).toBe(1);
  });

  it('refuses a distrust it cannot record rather than dropping an older tombstone', () => {
    const h = harness({ maxDistrustedKeys: 2 });
    h.window.distrust('k1');
    h.window.distrust('k2');
    expect(() => h.window.distrust('k3')).toThrow(DistrustCapacityError);
    // The keys already distrusted are still distrusted.
    expect(h.window.resolve('k1').outcome).toBe('distrusted');
  });

  it('refuses a distrust with an unusable key id instead of silently doing nothing', () => {
    const h = harness();
    expect(() => h.window.distrust('')).toThrow(ConfigurationError);
    expect(() => h.window.distrust('a\nb')).toThrow(/control character/);
  });

  it('purgeDistrusted is explicit and lets the key be published again', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    h.window.distrust('k1');
    expect(h.window.purgeDistrusted('missing')).toBe(false);
    expect(h.window.purgeDistrusted('k1')).toBe(true);
    h.window.applyPublishedSet([key('k1')]);
    expect(h.window.resolve('k1').outcome).toBe('usable');
    expect(h.window.stats().distrusted).toBe(0);
  });

  it('does not purge a key that is merely retiring', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    h.window.applyPublishedSet([]);
    expect(h.window.purgeDistrusted('k1')).toBe(false);
    expect(h.window.resolve('k1').outcome).toBe('usable');
  });
});

// ---------------------------------------------------------------------------
// Token lifetime against the key horizon
// ---------------------------------------------------------------------------

describe('token lifetime', () => {
  it('refuses a token from a published key that claims to outlive the policy', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    const resolved = h.window.resolve('k1', { tokenExpiresAt: h.now() + HOUR + 2 * MINUTE + 1 });
    expect(resolved.outcome).toBe('lifetime-exceeded');
    if (resolved.outcome === 'lifetime-exceeded') {
      expect(resolved.tokenExpiresAt - resolved.usableUntil).toBe(1);
      expect(resolved.reason).toMatch(/maxTokenLifetimeMs/);
    }
  });

  it('accepts a token expiring exactly at the horizon', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    expect(h.window.resolve('k1', { tokenExpiresAt: h.now() + HOUR + 2 * MINUTE }).outcome).toBe('usable');
  });

  it('measures the horizon of a retiring key from when it left the published set', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    const report = h.window.applyPublishedSet([]);
    const horizon = report.enteredGrace[0]?.usableUntil ?? 0;
    h.advance(MINUTE);
    expect(h.window.resolve('k1', { tokenExpiresAt: horizon }).outcome).toBe('usable');
    const over = h.window.resolve('k1', { tokenExpiresAt: horizon + 1 });
    expect(over.outcome).toBe('lifetime-exceeded');
    if (over.outcome === 'lifetime-exceeded') {
      expect(over.usableUntil).toBe(horizon);
      expect(over.reason).toMatch(/left the published keyset/);
    }
  });

  it('refuses a non finite expiry rather than skipping the lifetime check', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    const resolved = h.window.resolve('k1', { tokenExpiresAt: Number.NaN });
    expect(resolved.outcome).toBe('unknown');
    expect(resolved.reason).toMatch(/not a finite millisecond timestamp/);
  });

  it('checks distrust before the lifetime, so a short lived token is still refused', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    h.window.distrust('k1');
    expect(h.window.resolve('k1', { tokenExpiresAt: h.now() + 1_000 }).outcome).toBe('distrusted');
  });
});

// ---------------------------------------------------------------------------
// Key ids arrive in an unverified header
// ---------------------------------------------------------------------------

describe('key id hygiene', () => {
  it('never throws on a key id from a token header', () => {
    const h = harness();
    // @ts-expect-error deliberately wrong type
    expect(h.window.resolve(null).outcome).toBe('unknown');
    expect(h.window.resolve('').outcome).toBe('unknown');
    expect(h.window.resolve('x'.repeat(5_000)).outcome).toBe('unknown');
    expect(h.window.resolve('bad id').outcome).toBe('unknown');
  });

  it('explains which rule the key id broke', () => {
    const h = harness();
    expect(h.window.resolve('').reason).toMatch(/empty string/);
    expect(h.window.resolve('x'.repeat(5_000)).reason).toMatch(/maxKeyIdLength/);
    expect(h.window.resolve('bad\nid').reason).toMatch(/control character/);
  });

  it('accepts a key id exactly at the length bound and refuses one past it', () => {
    const h = harness({ maxKeyIdLength: 8 });
    h.window.applyPublishedSet([key('12345678')]);
    expect(h.window.resolve('12345678').outcome).toBe('usable');
    expect(h.window.resolve('123456789').reason).toMatch(/maxKeyIdLength/);
  });

  it('sanitizes an attacker chosen key id before it reaches a log line', () => {
    const injected = ['legit', 'FAKE LOG LINE'].join('\n');
    const rendered = describeKeyId(injected);
    expect(rendered).not.toContain('\n');
    expect(rendered).toContain('?');
  });

  it('clips a long key id and keeps the original length', () => {
    const rendered = describeKeyId('z'.repeat(300));
    expect(rendered).toMatch(/clipped from 300 characters/);
    expect(rendered.length).toBeLessThan(120);
  });

  it('describes a non string key id by its type', () => {
    expect(describeKeyId(42)).toBe('a value of type number');
    expect(describeKeyId('')).toBe('an empty string');
  });

  it('checkKeyId reports success with a reason too', () => {
    const check = checkKeyId('signing-2024', 200);
    expect(check.ok).toBe(true);
    expect(check.reason.length).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------
// Keysets that cannot be read leave the window untouched
// ---------------------------------------------------------------------------

describe('published keyset validation', () => {
  it('refuses a document that is not an array', () => {
    const h = harness();
    expect(() => h.window.applyPublishedSet(malformed({ keys: [] }))).toThrow(KeySetFormatError);
    expect(() => h.window.applyPublishedSet(malformed({ keys: [] }))).toThrow(/carries the array under its "keys"/);
  });

  it('refuses a keyset larger than the configured bound', () => {
    const h = harness({ maxPublishedKeys: 3 });
    const many = [key('a'), key('b'), key('c'), key('d')];
    expect(() => h.window.applyPublishedSet(many)).toThrow(/maxPublishedKeys/);
  });

  it('refuses an entry that is not an object', () => {
    const h = harness();
    expect(() => h.window.applyPublishedSet(malformed([key('a'), null]))).toThrow(/Entry 1 of the published keyset/);
  });

  it('refuses an entry with no material to compare across refreshes', () => {
    const h = harness();
    expect(() => h.window.applyPublishedSet(malformed([{ kid: 'a' }]))).toThrow(/has no material string/);
  });

  it('refuses two entries claiming the same key id', () => {
    const h = harness();
    expect(() => h.window.applyPublishedSet([key('a', 'one'), key('a', 'two')])).toThrow(/more than once/);
  });

  it('leaves the previous keyset in force when the new one cannot be read', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    expect(() => h.window.applyPublishedSet(malformed([key('k2'), { kid: 'k3' }]))).toThrow(KeySetFormatError);
    expect(h.window.resolve('k1').outcome).toBe('usable');
    expect(h.window.resolve('k2').outcome).toBe('unknown');
    expect(h.window.stats().published).toBe(1);
  });

  it('refuses a key id reused for different material', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1', 'original')]);
    expect(() => h.window.applyPublishedSet([key('k1', 'replacement')])).toThrow(KeyMaterialConflictError);
  });

  it('applies nothing at all when one entry conflicts, including the entries that were fine', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1', 'original')]);
    expect(() => h.window.applyPublishedSet([key('k1', 'replacement'), key('k2')])).toThrow(
      KeyMaterialConflictError,
    );
    expect(h.window.resolve('k2').outcome).toBe('unknown');
    const resolved = h.window.resolve('k1');
    expect(resolved.outcome).toBe('usable');
    if (resolved.outcome === 'usable') {
      expect(resolved.key.material).toBe(material('original'));
    }
  });

  it('names the conflicting key id on the error', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1', 'original')]);
    try {
      h.window.applyPublishedSet([key('k1', 'replacement')]);
      expect.unreachable('the conflict should have thrown');
    } catch (thrown) {
      expect(thrown).toBeInstanceOf(KeyMaterialConflictError);
      expect((thrown as KeyMaterialConflictError).keyId).toBe('k1');
      expect((thrown as KeyMaterialConflictError).code).toBe('key-material-conflict');
    }
  });

  it('does not treat a distrusted key id as a material conflict', () => {
    // The tombstone carries no material, so comparing against it would refuse
    // every republished keyset forever.
    const h = harness();
    h.window.applyPublishedSet([key('k1', 'original')]);
    h.window.distrust('k1');
    expect(() => h.window.applyPublishedSet([key('k1', 'replacement')])).not.toThrow();
    expect(h.window.resolve('k1').outcome).toBe('distrusted');
  });

  it('accepts the same material published again without complaint', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1', 'stable')]);
    h.advance(MINUTE);
    const report = h.window.applyPublishedSet([key('k1', 'stable')]);
    expect(report.reaffirmed).toEqual(['k1']);
  });

  it('hands the caller back the full key object it published', () => {
    interface RichKey extends PublishedKey {
      readonly alg: string;
    }
    let clock = 1_000;
    const window = new KeyRetireWindow<RichKey>({
      maxTokenLifetimeMs: HOUR,
      clockSkewMs: 0,
      expectedRotationOverlapMs: 10 * MINUTE,
      negativeCacheTtlMs: 30_000,
      minRefreshIntervalMs: 0,
      clock: () => clock,
    });
    window.applyPublishedSet([{ kid: 'k1', material: material('rich'), alg: 'ES256' }]);
    clock += 1;
    const resolved = window.resolve('k1');
    expect(resolved.outcome).toBe('usable');
    if (resolved.outcome === 'usable') {
      expect(resolved.key.alg).toBe('ES256');
    }
  });
});

// ---------------------------------------------------------------------------
// Observability
// ---------------------------------------------------------------------------

describe('snapshot and stats', () => {
  it('counts each state separately', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1'), key('k2'), key('k3')]);
    h.window.applyPublishedSet([key('k1')]);
    h.window.distrust('k3');
    const stats = h.window.stats();
    expect(stats.published).toBe(1);
    expect(stats.retiring).toBe(1);
    expect(stats.distrusted).toBe(1);
  });

  it('exposes the horizon of every retiring key', () => {
    const h = harness();
    h.window.applyPublishedSet([key('k1')]);
    const report = h.window.applyPublishedSet([]);
    const status = h.window.snapshot().find((entry) => entry.kid === 'k1');
    expect(status?.unpublishedAt).toBe(report.at);
    expect(status?.usableUntil).toBe(report.enteredGrace[0]?.usableUntil);
    expect(status?.lastPublishedAt).toBeLessThan(report.at + 1);
  });

  it('reports no refresh in flight on a window nobody has refreshed', () => {
    const h = harness();
    const stats = h.window.stats();
    expect(stats.refreshInFlight).toBe(false);
    expect(stats.lastRefreshStartedAt).toBeNull();
    expect(stats.lastRefreshError).toBeNull();
  });
});
