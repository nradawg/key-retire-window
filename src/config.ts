import { ConfigurationError, ClockError } from './errors.js';

/**
 * Ten years in milliseconds. Every duration option is capped here.
 *
 * WHY a cap at all: retention horizons are computed as timestamp plus duration,
 * and a caller who passes seconds where milliseconds were expected, or who
 * passes Infinity to mean "never retire", gets a horizon that no clock will
 * ever pass. That is a keyset that never retires anything, which is the exact
 * failure this module is built to prevent, arriving through the front door.
 */
export const MAX_DURATION_MS = 315_360_000_000;

export interface KeyRetireWindowOptions {
  /**
   * The longest lifetime, in milliseconds, that this verifier is willing to
   * accept on a token. This is a property of the verifier's own policy, not of
   * the issuer: it is the number you enforce when you check exp minus iat.
   */
  readonly maxTokenLifetimeMs: number;

  /**
   * Allowance, in milliseconds, for the issuer's clock running ahead of this
   * one. Added to every retention horizon so that a token minted at the last
   * possible instant on a fast clock is still inside the window here.
   */
  readonly clockSkewMs: number;

  /**
   * How long, in milliseconds, the issuer is expected to publish a new key
   * before it starts signing with it. Used only to bound negativeCacheTtlMs.
   */
  readonly expectedRotationOverlapMs: number;

  /**
   * How long, in milliseconds, to remember that a refresh looked for a key id
   * and did not find it. Must be shorter than expectedRotationOverlapMs.
   */
  readonly negativeCacheTtlMs: number;

  /**
   * Minimum interval, in milliseconds, between two refresh attempts against the
   * issuer, counted from the start of the previous attempt.
   */
  readonly minRefreshIntervalMs: number;

  /**
   * Override for how long an unpublished key stays usable. Defaults to
   * maxTokenLifetimeMs plus clockSkewMs, and may not be shorter than that.
   */
  readonly retentionMs?: number | undefined;

  /** Longest key id accepted from a token header or a published keyset. */
  readonly maxKeyIdLength?: number | undefined;

  /** Largest published keyset accepted from the issuer in one refresh. */
  readonly maxPublishedKeys?: number | undefined;

  /** Largest number of key ids remembered as "looked for, not found". */
  readonly maxNegativeCacheEntries?: number | undefined;

  /** Largest number of distrusted key ids remembered. */
  readonly maxDistrustedKeys?: number | undefined;

  /** Millisecond clock. Defaults to Date.now. Injected so tests can move time. */
  readonly clock?: (() => number) | undefined;
}

export interface NormalizedConfig {
  readonly maxTokenLifetimeMs: number;
  readonly clockSkewMs: number;
  readonly expectedRotationOverlapMs: number;
  readonly negativeCacheTtlMs: number;
  readonly minRefreshIntervalMs: number;
  readonly retentionMs: number;
  readonly maxKeyIdLength: number;
  readonly maxPublishedKeys: number;
  readonly maxNegativeCacheEntries: number;
  readonly maxDistrustedKeys: number;
  readonly clock: () => number;
}

function requireDuration(value: unknown, name: string, minimum: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new ConfigurationError(
      `${name} must be a finite number of milliseconds, and it was ${String(value)}. ` +
        'Every retention horizon in this window is a timestamp plus a duration, so a non finite ' +
        'duration produces a horizon that no clock ever passes and a key that never retires. ' +
        `Pass ${name} as a plain number of milliseconds.`,
    );
  }
  if (!Number.isInteger(value)) {
    throw new ConfigurationError(
      `${name} must be a whole number of milliseconds, and it was ${value}. ` +
        'Fractional milliseconds make retirement horizons compare inconsistently against a clock ' +
        `that only produces integers. Round ${name} before passing it.`,
    );
  }
  if (value < minimum) {
    throw new ConfigurationError(
      `${name} must be at least ${minimum} milliseconds, and it was ${value}. ` +
        (minimum > 0
          ? `A ${name} of zero disables the protection it exists to provide, so it is refused rather than accepted quietly.`
          : `A negative ${name} would move a retirement horizon into the past.`),
    );
  }
  if (value > MAX_DURATION_MS) {
    throw new ConfigurationError(
      `${name} must be at most ${MAX_DURATION_MS} milliseconds (ten years), and it was ${value}. ` +
        'A duration this large is almost always a unit mistake, such as passing seconds or ' +
        `a date instead of a span. Check the units on ${name}.`,
    );
  }
  return value;
}

function requireCount(value: unknown, name: string, fallback: number): number {
  if (value === undefined) {
    return fallback;
  }
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) {
    throw new ConfigurationError(
      `${name} must be a whole number of at least 1, and it was ${String(value)}. ` +
        'This bound is what keeps an attacker who sends unlimited distinct key ids from growing ' +
        `this window without limit, so it cannot be disabled. Pass a positive integer for ${name}.`,
    );
  }
  return value;
}

export function normalizeOptions(options: KeyRetireWindowOptions): NormalizedConfig {
  if (options === null || typeof options !== 'object') {
    throw new ConfigurationError(
      'KeyRetireWindow requires an options object describing the retention policy, and it ' +
        `received ${String(options)}. There are no defaults for the lifetime and skew settings ` +
        'because a wrong guess at either one silently changes how long a withdrawn key keeps ' +
        'verifying. Pass maxTokenLifetimeMs, clockSkewMs, expectedRotationOverlapMs, ' +
        'negativeCacheTtlMs and minRefreshIntervalMs explicitly.',
    );
  }

  const maxTokenLifetimeMs = requireDuration(options.maxTokenLifetimeMs, 'maxTokenLifetimeMs', 1);
  const clockSkewMs = requireDuration(options.clockSkewMs, 'clockSkewMs', 0);
  const expectedRotationOverlapMs = requireDuration(
    options.expectedRotationOverlapMs,
    'expectedRotationOverlapMs',
    1,
  );
  const negativeCacheTtlMs = requireDuration(options.negativeCacheTtlMs, 'negativeCacheTtlMs', 1);
  const minRefreshIntervalMs = requireDuration(options.minRefreshIntervalMs, 'minRefreshIntervalMs', 0);

  const floor = maxTokenLifetimeMs + clockSkewMs;
  const retentionMs =
    options.retentionMs === undefined ? floor : requireDuration(options.retentionMs, 'retentionMs', 1);

  /**
   * WHY this floor is not negotiable: retention is the answer to "how long could
   * a token signed by this key still be inside its own lifetime". A token minted
   * one millisecond before the issuer stopped publishing the key is valid for
   * maxTokenLifetimeMs after that, and an issuer clock running fast by
   * clockSkewMs pushes that further out. Anything shorter fails tokens that this
   * verifier's own policy says are still good.
   */
  if (retentionMs < floor) {
    throw new ConfigurationError(
      `retentionMs of ${retentionMs} is shorter than maxTokenLifetimeMs plus clockSkewMs, which is ${floor}. ` +
        'A token signed one millisecond before the issuer stopped publishing the key stays inside its own ' +
        `lifetime for ${maxTokenLifetimeMs} milliseconds after that, and an issuer clock ahead of this one by ` +
        `${clockSkewMs} milliseconds pushes that further out. A shorter retention rejects tokens that this ` +
        'verifier itself considers valid. Either raise retentionMs to at least ' +
        `${floor}, or lower maxTokenLifetimeMs so that shorter tokens are the ones actually being issued.`,
    );
  }

  /**
   * WHY the negative cache has to be shorter than the rotation overlap: the
   * negative entry is what stops a flood of unknown key ids from turning into a
   * flood of fetches, and it works by saying "we already looked, it was not
   * there". During a rotation the issuer publishes the new key first and starts
   * signing with it only after the overlap. If the negative entry outlives the
   * overlap, the first request carrying the new key id poisons the cache for
   * longer than it takes the issuer to start using that key, and every request
   * until the entry expires fails on a key that has been publicly available the
   * whole time.
   */
  if (negativeCacheTtlMs >= expectedRotationOverlapMs) {
    throw new ConfigurationError(
      `negativeCacheTtlMs of ${negativeCacheTtlMs} is not shorter than expectedRotationOverlapMs of ` +
        `${expectedRotationOverlapMs}. The negative entry records that a key id was looked for and not found. ` +
        'During a rotation the issuer publishes a key before it signs with it, so a probe that lands in that ' +
        'gap correctly finds nothing. If the entry outlives the overlap, the first request carrying the new ' +
        'key id suppresses refreshes past the moment the issuer starts signing with it, and every request ' +
        'until the entry expires fails on a key that was published all along. Set negativeCacheTtlMs well ' +
        `below ${expectedRotationOverlapMs}, or raise expectedRotationOverlapMs if the issuer really does ` +
        'publish that far ahead.',
    );
  }

  /**
   * WHY the cooldown may not exceed the negative cache duration: the cooldown is
   * global and the negative entry is per key id. If the cooldown is the longer
   * of the two, the negative entry expires while the cooldown is still blocking
   * the refetch, so the per key id duration you configured is never the binding
   * constraint and the real suppression window is silently the global one.
   */
  if (minRefreshIntervalMs > negativeCacheTtlMs) {
    throw new ConfigurationError(
      `minRefreshIntervalMs of ${minRefreshIntervalMs} is longer than negativeCacheTtlMs of ${negativeCacheTtlMs}. ` +
        'The refresh cooldown applies to every key id at once and the negative cache applies to one key id, so ' +
        'when the cooldown is the longer of the two the negative entry expires while the cooldown still blocks ' +
        'the refetch. The per key id duration you configured would never be the constraint that actually ' +
        'applies. Lower minRefreshIntervalMs to at most ' +
        `${negativeCacheTtlMs}, or raise negativeCacheTtlMs (keeping it below expectedRotationOverlapMs).`,
    );
  }

  const clock = options.clock ?? Date.now;
  if (typeof clock !== 'function') {
    throw new ConfigurationError(
      `clock must be a function returning milliseconds since the epoch, and it was ${String(options.clock)}. ` +
        'Pass a function, or leave clock unset to use Date.now.',
    );
  }

  return {
    maxTokenLifetimeMs,
    clockSkewMs,
    expectedRotationOverlapMs,
    negativeCacheTtlMs,
    minRefreshIntervalMs,
    retentionMs,
    maxKeyIdLength: requireCount(options.maxKeyIdLength, 'maxKeyIdLength', 200),
    maxPublishedKeys: requireCount(options.maxPublishedKeys, 'maxPublishedKeys', 64),
    maxNegativeCacheEntries: requireCount(options.maxNegativeCacheEntries, 'maxNegativeCacheEntries', 512),
    maxDistrustedKeys: requireCount(options.maxDistrustedKeys, 'maxDistrustedKeys', 1024),
    clock,
  };
}

/**
 * Reads a timestamp, either the caller's explicit override or the injected
 * clock, and refuses anything that is not a finite integer millisecond value.
 *
 * WHY the check is here and not at the comparison sites: a NaN compares false
 * against every horizon, so a NaN clock produces a window in which no key ever
 * passes its retirement time and no caller ever sees an error. Validating once
 * at the boundary is the only place where the failure is still visible.
 */
export function readClock(config: NormalizedConfig, override?: number | undefined): number {
  if (override !== undefined) {
    if (typeof override !== 'number' || !Number.isFinite(override)) {
      throw new ClockError(
        `The now override must be a finite millisecond timestamp, and it was ${String(override)}. ` +
          'A non finite timestamp compares false against every retirement horizon, so no key would ever ' +
          'be found expired and no error would ever be raised. Pass a number, or omit now to use the clock.',
      );
    }
    return Math.floor(override);
  }
  const value = config.clock();
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new ClockError(
      `The configured clock returned ${String(value)}, which is not a finite millisecond timestamp. ` +
        'Every retirement decision in this window is a comparison against a horizon computed from this ' +
        'value, and a non finite clock makes all of those comparisons false, so keys would stay usable ' +
        'forever without anything reporting a problem. Fix the clock function passed to KeyRetireWindow.',
    );
  }
  return Math.floor(value);
}
