import {
  ConfigurationError,
  DistrustCapacityError,
  KeyMaterialConflictError,
  describeKeyId,
  describeThrown,
} from './errors.js';
import { normalizeOptions, readClock } from './config.js';
import type { KeyRetireWindowOptions, NormalizedConfig } from './config.js';
import { checkKeyId, readPublishedSet, toStatus } from './keys.js';
import type { KeyRecord, KeyState, KeyStatus, PublishedKey } from './keys.js';

/**
 * What this window is willing to say about a key id from a token header.
 *
 * Every outcome other than `usable` carries a full sentence `reason`, because
 * these are the strings that end up in the log line an operator reads at three
 * in the morning while a rotation is failing. "unknown key id" is not enough to
 * tell a rotation from an attack from a misconfigured issuer.
 */
export type Resolution<K extends PublishedKey> =
  | {
      readonly outcome: 'usable';
      readonly kid: string;
      readonly key: K;
      readonly state: 'published' | 'retiring';
      /** Null while the key is published. A timestamp once it is retiring. */
      readonly usableUntil: number | null;
      readonly reason: string;
    }
  | {
      readonly outcome: 'retired';
      readonly kid: string;
      readonly retiredAt: number;
      readonly reason: string;
    }
  | {
      readonly outcome: 'distrusted';
      readonly kid: string;
      readonly distrustedAt: number;
      readonly distrustReason: string;
      readonly reason: string;
    }
  | {
      readonly outcome: 'lifetime-exceeded';
      readonly kid: string;
      readonly usableUntil: number;
      readonly tokenExpiresAt: number;
      readonly reason: string;
    }
  | {
      readonly outcome: 'unknown';
      readonly kid: string;
      readonly reason: string;
    };

export type SuppressionCause =
  | 'unusable-key-id'
  | 'already-resolved'
  | 'negative-cache'
  | 'cooldown';

/**
 * Whether a miss on this key id should turn into a fetch against the issuer.
 *
 * WHY this is a separate, inspectable decision rather than an internal detail:
 * the refresh on unknown key id path is driven entirely by an unverified
 * header string, which makes it the cheapest denial of service in any JWKS
 * client. Exposing the advice lets a caller meter it, and lets a test assert
 * that a flood of unknown key ids produces one fetch and not thousands.
 */
export type RefreshAdvice =
  | { readonly action: 'refresh'; readonly reason: string }
  | { readonly action: 'join'; readonly startedAt: number; readonly reason: string }
  | {
      readonly action: 'suppress';
      readonly cause: SuppressionCause;
      readonly retryAfterMs: number;
      readonly reason: string;
    };

export interface ReconcileReport {
  readonly at: number;
  /** Key ids the window had never seen before this refresh. */
  readonly added: readonly string[];
  /** Key ids that were published before and are published still. */
  readonly reaffirmed: readonly string[];
  /** Key ids that left the published set in this refresh, with their horizons. */
  readonly enteredGrace: readonly { readonly kid: string; readonly usableUntil: number }[];
  /** Key ids already in their grace window, whose horizon this refresh did not move. */
  readonly stillInGrace: readonly string[];
  /** Key ids that were in a grace window and appear in the published set again. */
  readonly restored: readonly string[];
  /** Distrusted key ids the issuer published again. These stay distrusted. */
  readonly refusedDistrustedRepublish: readonly string[];
  /** Retired key ids dropped from the table during this refresh. */
  readonly swept: readonly string[];
  /** Full sentence descriptions of anything an operator should look at. */
  readonly warnings: readonly string[];
}

export interface DistrustResult {
  readonly kid: string;
  readonly distrustedAt: number;
  readonly reason: string;
  /** True when this key id was already distrusted and the earlier record stands. */
  readonly alreadyDistrusted: boolean;
  /** The state the key was in immediately before, or null if it was never seen. */
  readonly previousState: KeyState | null;
}

export interface WindowStats {
  readonly published: number;
  readonly retiring: number;
  readonly distrusted: number;
  readonly negativeCacheEntries: number;
  readonly refreshInFlight: boolean;
  readonly lastRefreshStartedAt: number | null;
  readonly lastRefreshError: string | null;
}

export interface ResolveOptions {
  readonly now?: number | undefined;
  /**
   * The token's own expiry, in milliseconds since the epoch. When given, a
   * token claiming to outlive the key's retirement horizon is refused, because
   * it claims a lifetime this verifier's policy does not permit.
   */
  readonly tokenExpiresAt?: number | undefined;
}

interface InFlightRefresh {
  readonly startedAt: number;
  readonly promise: Promise<ReconcileReport>;
}

export type PublishedKeyFetcher<K extends PublishedKey> = () => Promise<readonly K[]> | readonly K[];

export interface RefreshableOptions<K extends PublishedKey> extends KeyRetireWindowOptions {
  /**
   * Fetches the issuer's current published keyset. Optional: a window without
   * one is driven entirely by applyPublishedSet from the caller's own poller.
   */
  readonly fetchPublishedKeys?: PublishedKeyFetcher<K> | undefined;
}

/**
 * A verification keyset that distinguishes a key leaving the published set from
 * a key being distrusted, and gives them different retention.
 */
export class KeyRetireWindow<K extends PublishedKey = PublishedKey> {
  readonly #config: NormalizedConfig;
  readonly #fetcher: PublishedKeyFetcher<K> | null;
  readonly #records = new Map<string, KeyRecord<K>>();
  /** Key id to the instant at which "we looked and it was not there" expires. */
  readonly #negative = new Map<string, number>();
  #inFlight: InFlightRefresh | null = null;
  #lastRefreshStartedAt: number | null = null;
  #lastRefreshError: string | null = null;
  #distrustedCount = 0;

  constructor(options: RefreshableOptions<K>) {
    this.#config = normalizeOptions(options);
    const fetcher = options === null || typeof options !== 'object' ? undefined : options.fetchPublishedKeys;
    if (fetcher !== undefined && typeof fetcher !== 'function') {
      throw new ConfigurationError(
        `fetchPublishedKeys must be a function returning the issuer's published keys, and it was ${String(fetcher)}. ` +
          'Omit it entirely if this window is driven by your own poller calling applyPublishedSet.',
      );
    }
    this.#fetcher = fetcher ?? null;
  }

  /** The retention applied to a key that leaves the published set. */
  get retentionMs(): number {
    return this.#config.retentionMs;
  }

  // ------------------------------------------------------------------
  // Reconciliation
  // ------------------------------------------------------------------

  /**
   * Reconciles the issuer's current published keyset against what this window
   * holds.
   *
   * The obvious implementation of this method is one line:
   *
   *     this.keys = new Map(published.map((k) => [k.kid, k]));
   *
   * That line is the bug this module exists to prevent. It makes a key
   * unusable the instant the issuer stops listing it, and tokens signed with
   * that key seconds before the rotation stay valid for their whole remaining
   * lifetime. Every one of them fails as an unknown key id.
   *
   * Here, a key that leaves the published set enters a grace window instead,
   * and a key that was distrusted is never brought back by anything the issuer
   * publishes.
   *
   * Validation happens in full before any state changes. A keyset that cannot
   * be read leaves the window exactly as it was, which keeps the previously
   * published keys in force rather than half applying a refresh.
   */
  applyPublishedSet(published: readonly K[], options?: { now?: number | undefined }): ReconcileReport {
    const at = readClock(this.#config, options?.now);
    const incoming = readPublishedSet<K>(published, this.#config.maxPublishedKeys, this.#config.maxKeyIdLength);

    /**
     * WHY the material conflict check runs as its own pass before any mutation:
     * once a single key has been moved into its grace window, refusing the rest
     * of the keyset leaves the window in a state that neither the issuer nor
     * the caller asked for.
     */
    for (const [kid, entry] of incoming) {
      const record = this.#records.get(kid);
      if (record === undefined || record.state === 'distrusted') {
        continue;
      }
      if (record.key.material !== entry.material) {
        /**
         * WHY this refuses instead of taking the newer material: the two
         * candidates disagree about which key the id names, and tokens signed
         * with the older one are almost certainly still in circulation.
         * Accepting the new material fails those tokens; keeping the old one
         * fails the new ones. Neither is a decision this process has the
         * information to make, so it makes neither and says so.
         */
        throw new KeyMaterialConflictError(
          kid,
          `The issuer published key id ${describeKeyId(kid)} with material that differs from the material ` +
            'this window already holds for that key id. A key id is supposed to name one key, so this is ' +
            'either an issuer that reused an id for a new key or a response that did not come from the ' +
            'issuer. Tokens signed with the material already held are probably still in circulation, and ' +
            'tokens signed with the new material may already be arriving, so accepting either one rejects ' +
            'the other. Nothing in this window has been changed and the previously held keys are still in ' +
            'force. Investigate the issuer, and if the id really was reused, distrust it and let the ' +
            'republished key be added under a fresh id.',
        );
      }
    }

    const added: string[] = [];
    const reaffirmed: string[] = [];
    const enteredGrace: { kid: string; usableUntil: number }[] = [];
    const stillInGrace: string[] = [];
    const restored: string[] = [];
    const refusedDistrustedRepublish: string[] = [];
    const warnings: string[] = [];

    for (const [kid, record] of this.#records) {
      const entry = incoming.get(kid);

      if (record.state === 'distrusted') {
        if (entry !== undefined) {
          /**
           * WHY the issuer does not get to undo a distrust: distrust is the
           * operator saying the private key is in someone else's hands. The
           * issuer publishing it again is either a rollback that has not caught
           * up or the compromise itself talking. Both are reasons to keep the
           * key dead, and neither is a reason to bring it back.
           */
          refusedDistrustedRepublish.push(kid);
          warnings.push(
            `The issuer published key id ${describeKeyId(kid)}, which was distrusted at ` +
              `${record.distrustedAt ?? 0}. It remains distrusted and will not verify anything. A ` +
              'distrusted key coming back in the published set means either the issuer rolled back a ' +
              'revocation or the published keyset is not the one you think it is. Both are worth an alert.',
          );
        }
        continue;
      }

      if (entry !== undefined) {
        if (record.state === 'retiring') {
          restored.push(kid);
        } else {
          reaffirmed.push(kid);
        }
        record.key = entry;
        record.state = 'published';
        record.lastPublishedAt = at;
        record.unpublishedAt = null;
        record.usableUntil = null;
        continue;
      }

      if (record.state === 'published') {
        const usableUntil = at + this.#config.retentionMs;
        record.state = 'retiring';
        record.unpublishedAt = at;
        record.usableUntil = usableUntil;
        enteredGrace.push({ kid, usableUntil });
      } else {
        /**
         * WHY the horizon is not recomputed here: the naive version writes
         * usableUntil = now + retentionMs every time it notices the key is
         * missing. With a poller running more often than the retention, that
         * pushes the horizon forward on every tick and the key never retires at
         * all. The horizon belongs to the moment the key left the published
         * set, and that moment has already happened.
         */
        stillInGrace.push(kid);
      }
    }

    for (const [kid, entry] of incoming) {
      if (this.#records.has(kid)) {
        continue;
      }
      this.#records.set(kid, {
        key: entry,
        state: 'published',
        firstSeenAt: at,
        lastPublishedAt: at,
        unpublishedAt: null,
        usableUntil: null,
        distrustedAt: null,
        distrustReason: null,
      });
      added.push(kid);
      // A key id we just learned about must not stay marked as "looked for,
      // not found", or the next miss would be suppressed against a key that is
      // now sitting in the table.
      this.#negative.delete(kid);
    }

    if (incoming.size === 0 && reaffirmed.length + restored.length + added.length === 0 && this.#records.size > 0) {
      warnings.push(
        'The issuer published an empty keyset while this window still holds keys. Every published key has ' +
          'entered its grace window rather than disappearing, so verification keeps working for the length ' +
          'of the retention, but an empty keyset is almost always a bad deploy or a wrong endpoint rather ' +
          'than an intentional wind down. Check the issuer before the grace window ends.',
      );
    }

    const swept = this.#sweep(at);
    return {
      at,
      added,
      reaffirmed,
      enteredGrace,
      stillInGrace,
      restored,
      refusedDistrustedRepublish,
      swept,
      warnings,
    };
  }

  /**
   * Declares a key compromised. It stops verifying immediately, including for
   * tokens it signed before this call.
   *
   * WHY this is not "remove it from the keyset and let the grace window run
   * out": the grace window exists because an unpublished key was withdrawn on a
   * schedule and the tokens it signed are legitimate. A distrusted key is the
   * opposite case. Its tokens may have been minted by whoever holds the stolen
   * private key, and every millisecond of retention is a millisecond in which
   * they verify. The two events share an implementation in most JWKS clients,
   * which is why widening a cache TTL to fix rotation makes revocation slower.
   *
   * Distrusting a key id this window has never seen is allowed and creates the
   * tombstone anyway, because learning that a key is compromised before you
   * have ever fetched it is a good outcome, not an error.
   */
  distrust(kid: string, options?: { now?: number | undefined; reason?: string | undefined }): DistrustResult {
    const at = readClock(this.#config, options?.now);
    const check = checkKeyId(kid, this.#config.maxKeyIdLength);
    if (!check.ok) {
      throw new ConfigurationError(
        `distrust was called with an unusable key id. ${check.reason} A distrust that cannot be recorded ` +
          'would leave the key verifying, so it is refused rather than accepted as a no op.',
      );
    }

    const reason =
      options?.reason !== undefined && options.reason.length > 0
        ? options.reason
        : 'No reason was recorded by the operator who distrusted this key.';

    const existing = this.#records.get(kid);
    if (existing !== undefined && existing.state === 'distrusted') {
      /**
       * WHY the first distrust wins: the earliest recorded distrust time is the
       * conservative one, and overwriting it with a later timestamp would move
       * the moment of compromise forward in the audit record.
       */
      return {
        kid,
        distrustedAt: existing.distrustedAt ?? at,
        reason: existing.distrustReason ?? reason,
        alreadyDistrusted: true,
        previousState: 'distrusted',
      };
    }

    if (this.#distrustedCount >= this.#config.maxDistrustedKeys) {
      throw new DistrustCapacityError(
        this.#config.maxDistrustedKeys,
        `This window already remembers ${this.#distrustedCount} distrusted key ids, which is the configured ` +
          `maxDistrustedKeys. The distrust of ${describeKeyId(kid)} has not been recorded and that key is ` +
          'still able to verify tokens. Older tombstones are not evicted to make room, because forgetting ' +
          'that a key was distrusted is exactly the state in which the issuer republishing it would bring ' +
          'it back to life. Raise maxDistrustedKeys, or call purgeDistrusted for key ids whose material is ' +
          'provably destroyed.',
      );
    }

    const previousState = existing?.state ?? null;
    const record: KeyRecord<K> = existing ?? {
      key: { kid, material: '' } as K,
      state: 'distrusted',
      firstSeenAt: at,
      lastPublishedAt: null,
      unpublishedAt: null,
      usableUntil: null,
      distrustedAt: at,
      distrustReason: reason,
    };
    record.state = 'distrusted';
    record.distrustedAt = at;
    record.distrustReason = reason;
    // A distrusted key has no remaining usable time, so the grace horizon is
    // cleared rather than left behind where a later reader might trust it.
    record.usableUntil = null;
    this.#records.set(kid, record);
    this.#distrustedCount += 1;
    // A distrusted key id must never be treated as a reason to go and ask the
    // issuer about it, so the negative entry is dropped and adviseRefresh
    // answers from the tombstone instead.
    this.#negative.delete(kid);

    return { kid, distrustedAt: at, reason, alreadyDistrusted: false, previousState };
  }

  /**
   * Forgets a distrust tombstone.
   *
   * This is deliberately explicit and never happens on its own. Call it only
   * when the key material is provably destroyed, because after this call the
   * issuer republishing that key id will add the key back as a live key.
   */
  purgeDistrusted(kid: string): boolean {
    const record = this.#records.get(kid);
    if (record === undefined || record.state !== 'distrusted') {
      return false;
    }
    this.#records.delete(kid);
    this.#distrustedCount -= 1;
    return true;
  }

  // ------------------------------------------------------------------
  // Resolution
  // ------------------------------------------------------------------

  /**
   * Answers what this window will do with a key id, without any I/O.
   *
   * This never throws on the key id itself. The key id came out of an
   * unverified token header, so throwing per request would hand any caller a
   * denial of service against the verifier.
   */
  resolve(kid: string, options?: ResolveOptions): Resolution<K> {
    const at = readClock(this.#config, options?.now);
    const check = checkKeyId(kid, this.#config.maxKeyIdLength);
    if (!check.ok) {
      return { outcome: 'unknown', kid: typeof kid === 'string' ? kid : '', reason: check.reason };
    }

    const record = this.#records.get(kid);
    if (record === undefined) {
      return {
        outcome: 'unknown',
        kid,
        reason:
          `No key with id ${describeKeyId(kid)} is held by this window. It may be a key the issuer published ` +
          'after the last refresh, a key that finished retiring long enough ago to be swept, or a key id ' +
          'that never existed. Use resolveWithRefresh if a fetch against the issuer is acceptable here.',
      };
    }

    if (record.state === 'distrusted') {
      const distrustedAt = record.distrustedAt ?? at;
      return {
        outcome: 'distrusted',
        kid,
        distrustedAt,
        distrustReason: record.distrustReason ?? 'No reason was recorded.',
        reason:
          `Key id ${describeKeyId(kid)} was distrusted at ${distrustedAt} and will not verify anything, ` +
          'including tokens it signed before that instant. Distrust means the private key is assumed to be ' +
          'in someone else\'s hands, so the age of the token says nothing about who minted it. ' +
          `The reason recorded was: ${record.distrustReason ?? 'none'}.`,
      };
    }

    if (record.state === 'retiring') {
      const usableUntil = record.usableUntil ?? 0;
      if (at > usableUntil) {
        return {
          outcome: 'retired',
          kid,
          retiredAt: usableUntil,
          reason:
            `Key id ${describeKeyId(kid)} left the issuer's published keyset at ${record.unpublishedAt ?? 0} and ` +
            `finished retiring at ${usableUntil}, which is ${at - usableUntil} milliseconds ago. Every token ` +
            'this key could have signed is now past the longest lifetime this verifier accepts, so a token ' +
            'still presenting it was either minted outside that policy or replayed. Refreshing the keyset ' +
            'will not help, because the issuer already stopped publishing this key.',
        };
      }
    }

    /**
     * The horizon a conforming token cannot outlive. For a published key the
     * issuer may still be signing right now, so the horizon runs from the
     * present. For a retiring key the last possible signing moment has already
     * passed, so the horizon is the grace horizon itself.
     */
    const horizon =
      record.state === 'published'
        ? at + this.#config.maxTokenLifetimeMs + this.#config.clockSkewMs
        : record.usableUntil ?? at;

    if (options?.tokenExpiresAt !== undefined) {
      const tokenExpiresAt = options.tokenExpiresAt;
      if (typeof tokenExpiresAt !== 'number' || !Number.isFinite(tokenExpiresAt)) {
        return {
          outcome: 'unknown',
          kid,
          reason:
            `The tokenExpiresAt passed for key id ${describeKeyId(kid)} was ${String(tokenExpiresAt)}, which is ` +
            'not a finite millisecond timestamp. A non finite expiry compares false against every horizon, ' +
            'so accepting it would silently skip the lifetime check. Parse the exp claim before calling, ' +
            'and reject the token if it has no usable expiry.',
        };
      }
      if (tokenExpiresAt > horizon) {
        return {
          outcome: 'lifetime-exceeded',
          kid,
          usableUntil: horizon,
          tokenExpiresAt,
          reason:
            `A token presenting key id ${describeKeyId(kid)} expires at ${tokenExpiresAt}, which is ` +
            `${tokenExpiresAt - horizon} milliseconds past the latest expiry any token signed by this key ` +
            `could legitimately carry (${horizon}). That horizon comes from maxTokenLifetimeMs of ` +
            `${this.#config.maxTokenLifetimeMs} plus clockSkewMs of ${this.#config.clockSkewMs}` +
            (record.state === 'retiring'
              ? `, measured from the moment the key left the published keyset at ${record.unpublishedAt ?? 0}.`
              : ', measured from now.') +
            ' Either the issuer is minting tokens longer lived than this verifier accepts, in which case ' +
            'raise maxTokenLifetimeMs and lengthen the retention with it, or the token is not what it claims.',
        };
      }
    }

    return {
      outcome: 'usable',
      kid,
      key: record.key,
      state: record.state,
      usableUntil: record.usableUntil,
      reason:
        record.state === 'published'
          ? `Key id ${describeKeyId(kid)} is in the issuer's published keyset.`
          : `Key id ${describeKeyId(kid)} left the published keyset at ${record.unpublishedAt ?? 0} and stays ` +
            `usable until ${record.usableUntil ?? 0}, which is the last instant a token it signed can still ` +
            'be inside the lifetime this verifier accepts.',
    };
  }

  // ------------------------------------------------------------------
  // Refresh on unknown key id
  // ------------------------------------------------------------------

  /**
   * Decides whether a miss on this key id should become a fetch.
   *
   * The order of the checks is the order of certainty. A key id this window
   * already holds needs no fetch at all, whatever state it is in. A key id we
   * already looked for and did not find needs no fetch until that knowledge
   * goes stale. Only then do the concurrency and rate limits apply.
   */
  adviseRefresh(kid: string, options?: { now?: number | undefined }): RefreshAdvice {
    const at = readClock(this.#config, options?.now);
    const check = checkKeyId(kid, this.#config.maxKeyIdLength);
    if (!check.ok) {
      return {
        action: 'suppress',
        cause: 'unusable-key-id',
        retryAfterMs: 0,
        reason:
          `No refresh will be made for this key id. ${check.reason} A key id that cannot be stored cannot ` +
          'be looked up either, so fetching would be work done on behalf of a request that can never succeed.',
      };
    }

    const record = this.#records.get(kid);
    if (record !== undefined) {
      /**
       * WHY a distrusted or retired key id must not drive a fetch: both are
       * settled answers that no issuer response can change. Without this check,
       * replaying one revoked token in a loop is a free way to make the
       * verifier hammer the issuer.
       */
      return {
        action: 'suppress',
        cause: 'already-resolved',
        retryAfterMs: 0,
        reason:
          `No refresh is needed for key id ${describeKeyId(kid)}, because this window already holds it in ` +
          `state ${record.state}. Fetching the issuer's keyset cannot change that answer, and doing it on ` +
          'demand would let a replayed token drive traffic to the issuer.',
      };
    }

    const negativeUntil = this.#negative.get(kid);
    if (negativeUntil !== undefined) {
      if (at < negativeUntil) {
        return {
          action: 'suppress',
          cause: 'negative-cache',
          retryAfterMs: negativeUntil - at,
          reason:
            `A refresh already looked for key id ${describeKeyId(kid)} and the issuer did not publish it. ` +
            `That result is held for ${this.#config.negativeCacheTtlMs} milliseconds and has ` +
            `${negativeUntil - at} left. The duration is kept below the expected rotation overlap of ` +
            `${this.#config.expectedRotationOverlapMs} milliseconds so that a key id probed in the gap ` +
            'between publication and first use is retried before the issuer starts signing with it.',
        };
      }
      this.#negative.delete(kid);
    }

    const inFlight = this.#inFlight;
    if (inFlight !== null) {
      return {
        action: 'join',
        startedAt: inFlight.startedAt,
        reason:
          `A refresh started at ${inFlight.startedAt} is already running, so this miss on key id ` +
          `${describeKeyId(kid)} should wait for it rather than start a second fetch. Collapsing concurrent ` +
          'misses is what keeps a burst of requests carrying a new key id from becoming a burst of ' +
          'requests to the issuer.',
      };
    }

    const lastStartedAt = this.#lastRefreshStartedAt;
    if (lastStartedAt !== null) {
      const elapsed = at - lastStartedAt;
      if (elapsed < this.#config.minRefreshIntervalMs) {
        return {
          action: 'suppress',
          cause: 'cooldown',
          retryAfterMs: this.#config.minRefreshIntervalMs - elapsed,
          reason:
            `The last refresh started ${elapsed} milliseconds ago and the configured minRefreshIntervalMs is ` +
            `${this.#config.minRefreshIntervalMs}, so no fetch will be made for key id ${describeKeyId(kid)} ` +
            `for another ${this.#config.minRefreshIntervalMs - elapsed} milliseconds. This limit is global ` +
            'rather than per key id, because the key id is attacker chosen and a per key id limit is trivially ' +
            'bypassed by varying it.',
        };
      }
    }

    return {
      action: 'refresh',
      reason:
        `Key id ${describeKeyId(kid)} is not held by this window, no refresh is in flight, and the cooldown ` +
        'has elapsed, so fetching the issuer keyset is the right move.',
    };
  }

  /**
   * Fetches the issuer keyset and reconciles it, collapsing concurrent callers
   * onto one fetch.
   *
   * A call made while another refresh is running returns that refresh's promise
   * rather than starting a second one.
   */
  refresh(options?: { now?: number | undefined }): Promise<ReconcileReport> {
    const existing = this.#inFlight;
    if (existing !== null) {
      return existing.promise;
    }
    const fetcher = this.#fetcher;
    if (fetcher === null) {
      return Promise.reject(
        new ConfigurationError(
          'refresh was called on a window constructed without fetchPublishedKeys, so there is nothing to ' +
            'fetch. Either pass fetchPublishedKeys when constructing the window, or drive it from your own ' +
            'poller by calling applyPublishedSet with the keyset you fetched.',
        ),
      );
    }

    const startedAt = readClock(this.#config, options?.now);
    /**
     * WHY the cooldown clock starts at the attempt rather than at a successful
     * result: an issuer that is failing is the case where a retry storm does
     * the most damage, and a cooldown that only starts on success does not
     * apply at all while the issuer is down.
     */
    this.#lastRefreshStartedAt = startedAt;

    let entry!: InFlightRefresh;
    /**
     * WHY the fetcher call is deferred by a microtask: an async method body
     * runs synchronously up to its first await, so a fetcher that throws
     * synchronously would run the cleanup that clears #inFlight before the
     * assignment below had happened, leaving a stale in flight marker that
     * never clears and a window that can never refresh again.
     */
    const promise = Promise.resolve()
      .then(async (): Promise<ReconcileReport> => {
        try {
          const published = await fetcher();
          this.#lastRefreshError = null;
          return this.applyPublishedSet(published, options?.now === undefined ? undefined : { now: options.now });
        } catch (thrown) {
          this.#lastRefreshError = describeThrown(thrown);
          throw thrown;
        }
      })
      .finally(() => {
        if (this.#inFlight === entry) {
          this.#inFlight = null;
        }
      });
    entry = { startedAt, promise };
    this.#inFlight = entry;
    // Bookkeeping only. The caller still receives the rejection through the
    // returned promise; this just stops Node from reporting the shared handle
    // as unhandled when every caller happens to ignore it.
    promise.catch(() => undefined);
    return promise;
  }

  /**
   * Resolves a key id, fetching the issuer keyset once if the key id is unknown
   * and the refresh gate allows it.
   *
   * Never fetches for a key id this window already holds, whatever its state.
   */
  async resolveWithRefresh(kid: string, options?: ResolveOptions): Promise<Resolution<K>> {
    const observedAt = readClock(this.#config, options?.now);
    const first = this.resolve(kid, { ...options, now: observedAt });
    if (first.outcome !== 'unknown') {
      return first;
    }

    const advice = this.adviseRefresh(kid, { now: observedAt });
    if (advice.action === 'suppress') {
      return {
        outcome: 'unknown',
        kid: first.kid,
        reason: `${first.reason} No refresh was made. ${advice.reason}`,
      };
    }

    const inFlight = this.#inFlight;
    let refreshStartedAt: number;
    try {
      if (advice.action === 'join' && inFlight !== null) {
        refreshStartedAt = inFlight.startedAt;
        await inFlight.promise;
      } else {
        refreshStartedAt = observedAt;
        await this.refresh({ now: observedAt });
      }
    } catch (thrown) {
      if (thrown instanceof KeyMaterialConflictError || thrown instanceof ConfigurationError) {
        // A key id serving two different keys, or a window that was never given
        // a way to fetch, are not misses to be cached. Both need a human, and
        // no per request answer would be honest about either, so they propagate.
        throw thrown;
      }
      /**
       * WHY a failed fetch does not write a negative entry: the entry means
       * "the issuer does not publish this key id". A timeout or a 503 says
       * nothing about the issuer's keyset, and recording it as absence would
       * keep the key failing for the whole negative duration after the issuer
       * recovered. The cooldown still applies, so this does not become a retry
       * storm.
       */
      return {
        outcome: 'unknown',
        kid: first.kid,
        reason:
          `${first.reason} A refresh was attempted and failed with ${describeThrown(thrown)}. Nothing has ` +
          'been recorded about whether the issuer publishes this key id, because a failed fetch is not ' +
          'evidence of absence, so the next attempt after the cooldown will try again.',
      };
    }

    const after = this.resolve(kid, { ...options, now: options?.now });
    if (after.outcome === 'unknown') {
      /**
       * WHY the negative entry is only written when the fetch started at or
       * after this caller observed the miss: joining an in flight refresh is
       * free, but that refresh may have been sent before the issuer published
       * the key. Recording its result as absence would cache a stale answer for
       * a key id that was live by the time the request arrived, and during a
       * rotation that is precisely the key everyone is asking about. When the
       * fetch predates the miss, this caller simply learns nothing and the next
       * attempt after the cooldown asks again.
       */
      if (refreshStartedAt >= observedAt) {
        this.#recordNegative(kid, readClock(this.#config, options?.now));
      }
    }
    return after;
  }

  // ------------------------------------------------------------------
  // Observability
  // ------------------------------------------------------------------

  /** Every key this window holds, in insertion order, with its retirement state. */
  snapshot(): readonly KeyStatus[] {
    const out: KeyStatus[] = [];
    for (const [kid, record] of this.#records) {
      out.push(toStatus(kid, record));
    }
    return out;
  }

  stats(): WindowStats {
    let published = 0;
    let retiring = 0;
    let distrusted = 0;
    for (const record of this.#records.values()) {
      if (record.state === 'published') {
        published += 1;
      } else if (record.state === 'retiring') {
        retiring += 1;
      } else {
        distrusted += 1;
      }
    }
    return {
      published,
      retiring,
      distrusted,
      negativeCacheEntries: this.#negative.size,
      refreshInFlight: this.#inFlight !== null,
      lastRefreshStartedAt: this.#lastRefreshStartedAt,
      lastRefreshError: this.#lastRefreshError,
    };
  }

  // ------------------------------------------------------------------
  // Internals
  // ------------------------------------------------------------------

  #recordNegative(kid: string, at: number): void {
    if (this.#negative.size >= this.#config.maxNegativeCacheEntries) {
      for (const [candidate, expiresAt] of this.#negative) {
        if (at >= expiresAt) {
          this.#negative.delete(candidate);
        }
      }
    }
    if (this.#negative.size >= this.#config.maxNegativeCacheEntries) {
      /**
       * WHY evicting the oldest negative entry is safe here, when evicting the
       * oldest distrust tombstone is not: losing a negative entry costs at most
       * one extra fetch, and the cooldown bounds that. Losing a distrust
       * tombstone brings a compromised key back to life. The two tables look
       * alike and must not be treated alike.
       */
      const oldest = this.#negative.keys().next();
      if (oldest.done !== true) {
        this.#negative.delete(oldest.value);
      }
    }
    // Delete before setting so a rewritten entry moves to the end of the
    // insertion order and the eviction above stays oldest first.
    this.#negative.delete(kid);
    this.#negative.set(kid, at + this.#config.negativeCacheTtlMs);
  }

  /**
   * Drops retired records once they are old enough that no answer depends on
   * them any more.
   *
   * A retired record is kept for one negative cache duration past its horizon
   * so that resolve can keep saying "this key finished retiring" instead of
   * "unknown key id", which is the difference between an answer an operator can
   * act on and one that sends them looking at the issuer. Distrust tombstones
   * are never swept.
   */
  #sweep(at: number): string[] {
    const swept: string[] = [];
    for (const [kid, record] of this.#records) {
      if (record.state !== 'retiring' || record.usableUntil === null) {
        continue;
      }
      if (at > record.usableUntil + this.#config.negativeCacheTtlMs) {
        this.#records.delete(kid);
        swept.push(kid);
      }
    }
    for (const [kid, expiresAt] of this.#negative) {
      if (at >= expiresAt) {
        this.#negative.delete(kid);
      }
    }
    return swept;
  }
}
