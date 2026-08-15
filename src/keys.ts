import { KeySetFormatError, describeKeyId } from './errors.js';

/**
 * The minimum a published key has to carry.
 *
 * `material` is an opaque, stable string identity for the key: a PEM body, a
 * canonical serialization of a JWK, or a thumbprint. It is never parsed here
 * and never used to verify anything. It exists so that this window can answer
 * one question: is the key the issuer just published under this key id the same
 * key it published under that key id before.
 *
 * Callers usually widen this type with whatever their verifier needs (a parsed
 * KeyObject, an alg, a curve name). KeyRetireWindow is generic over the key
 * type and hands the whole object back on resolve, so those extra fields
 * survive the round trip untouched.
 */
export interface PublishedKey {
  readonly kid: string;
  readonly material: string;
}

/**
 * Where a key sits in its retirement.
 *
 * `published`  the issuer listed it in the most recent successful refresh.
 * `retiring`   the issuer stopped listing it. Still usable until usableUntil.
 * `distrusted` an operator declared it compromised. Never usable again.
 *
 * There is deliberately no single "gone" state shared by the last two. The
 * whole point of this module is that leaving the published set and being
 * distrusted are different events with different retention.
 */
export type KeyState = 'published' | 'retiring' | 'distrusted';

export interface KeyRecord<K extends PublishedKey> {
  key: K;
  state: KeyState;
  firstSeenAt: number;
  /** Last refresh at which the issuer listed this key. Null if never published. */
  lastPublishedAt: number | null;
  /** When this window first observed the key missing from the published set. */
  unpublishedAt: number | null;
  /**
   * The instant after which a retiring key stops verifying. Null while the key
   * is published, because a published key has no horizon yet, and null for a
   * distrusted key, because a distrusted key has no remaining usable time at all.
   */
  usableUntil: number | null;
  distrustedAt: number | null;
  distrustReason: string | null;
}

/** A read only view of one key's retirement state, for logging and metrics. */
export interface KeyStatus {
  readonly kid: string;
  readonly state: KeyState;
  readonly firstSeenAt: number;
  readonly lastPublishedAt: number | null;
  readonly unpublishedAt: number | null;
  readonly usableUntil: number | null;
  readonly distrustedAt: number | null;
  readonly distrustReason: string | null;
}

export interface KeyIdCheck {
  readonly ok: boolean;
  readonly reason: string;
}

/**
 * Decides whether a string may be used as a key id at all.
 *
 * WHY this runs before anything else touches the string: on the resolve path
 * the key id came out of an unverified token header, so it is attacker chosen.
 * It is about to become a map key in the record table and in the negative
 * cache. Without a length bound and a shape rule, a caller can push megabyte
 * strings into both, and without the control character rule those strings reach
 * log lines with newlines in them.
 */
export function checkKeyId(keyId: unknown, maxKeyIdLength: number): KeyIdCheck {
  if (typeof keyId !== 'string') {
    return {
      ok: false,
      reason:
        `The key id was ${describeKeyId(keyId)} rather than a string, so it cannot identify a key. ` +
        'A JOSE header kid is defined as a string. Read the header field as a string, or reject the ' +
        'token before it reaches this window.',
    };
  }
  if (keyId.length === 0) {
    return {
      ok: false,
      reason:
        'The key id was an empty string, which identifies no key and would collide with every other ' +
        'empty key id. Reject the token, or fix the issuer so that every published key carries a ' +
        'non empty kid.',
    };
  }
  if (keyId.length > maxKeyIdLength) {
    return {
      ok: false,
      reason:
        `The key id is ${keyId.length} characters, which is longer than the configured maxKeyIdLength of ` +
        `${maxKeyIdLength}. Long key ids are refused before they can be stored, because on the resolve ` +
        'path the key id comes from an unverified token header and would otherwise let a caller grow ' +
        'the negative cache without limit. Raise maxKeyIdLength if the issuer really uses key ids this long.',
    };
  }
  for (const char of keyId) {
    const code = char.codePointAt(0) ?? 0;
    if (code < 0x20 || code === 0x7f) {
      return {
        ok: false,
        reason:
          `The key id ${describeKeyId(keyId)} contains a control character at code point ${code}. ` +
          'Control characters in a key id serve no purpose and would let an unverified token header ' +
          'inject line breaks into log output. Reject the token, or fix the issuer to use printable key ids.',
      };
    }
  }
  return { ok: true, reason: 'The key id is usable as an identifier.' };
}

/**
 * Validates a keyset exactly as the issuer handed it over, before any of it is
 * allowed to change state.
 *
 * WHY it returns a map instead of validating in place: reconciliation is
 * transactional. A keyset with a duplicate key id or a bad entry must leave the
 * window exactly as it was, because the alternative is a partially applied
 * refresh in which some keys entered their grace window and others did not.
 */
export function readPublishedSet<K extends PublishedKey>(
  published: unknown,
  maxPublishedKeys: number,
  maxKeyIdLength: number,
): Map<string, K> {
  if (!Array.isArray(published)) {
    throw new KeySetFormatError(
      `A published keyset must be an array of keys, and this one was ${typeof published}. ` +
        'Nothing in this window has been changed. Unwrap the issuer document first: a JWKS carries ' +
        'the array under its "keys" property.',
    );
  }
  if (published.length > maxPublishedKeys) {
    throw new KeySetFormatError(
      `The published keyset contains ${published.length} keys, which is more than the configured ` +
        `maxPublishedKeys of ${maxPublishedKeys}. A keyset this large is usually a wrong endpoint or an ` +
        'issuer that never retires anything, and accepting it would let one refresh grow this window ' +
        'without bound. Nothing has been changed. Raise maxPublishedKeys if the issuer genuinely ' +
        'publishes this many keys at once.',
    );
  }

  const byKeyId = new Map<string, K>();
  for (let index = 0; index < published.length; index += 1) {
    const entry: unknown = published[index];
    if (entry === null || typeof entry !== 'object') {
      throw new KeySetFormatError(
        `Entry ${index} of the published keyset is ${String(entry)} rather than an object with a kid and ` +
          'material. Nothing in this window has been changed. Filter unusable entries out before calling, ' +
          'or fix the issuer document.',
      );
    }
    const candidate = entry as { kid?: unknown; material?: unknown };
    const check = checkKeyId(candidate.kid, maxKeyIdLength);
    if (!check.ok) {
      throw new KeySetFormatError(
        `Entry ${index} of the published keyset has an unusable key id. ${check.reason} ` +
          'Nothing in this window has been changed, so the previously published keys are still the ones in force.',
      );
    }
    const kid = candidate.kid as string;
    if (typeof candidate.material !== 'string' || candidate.material.length === 0) {
      throw new KeySetFormatError(
        `Entry ${index} of the published keyset, with key id ${describeKeyId(kid)}, has no material string. ` +
          'The material is the stable identity this window compares across refreshes to notice a key id ' +
          'being reused for different key material, so an entry without one cannot be checked at all. ' +
          'Pass a PEM body, a canonical JWK serialization, or a thumbprint as material. Nothing has been changed.',
      );
    }
    if (byKeyId.has(kid)) {
      /**
       * WHY a duplicate is fatal rather than last write wins: the two entries
       * disagree about which key the id names, and picking one silently means
       * every token carrying that id is verified against a key chosen by array
       * order. That is a coin flip dressed up as a decision.
       */
      throw new KeySetFormatError(
        `The published keyset lists key id ${describeKeyId(kid)} more than once, at entry ${index} and earlier. ` +
          'Two entries claiming the same key id disagree about which key that id names, and resolving it by ' +
          'array order would verify tokens against whichever entry happened to come last. Nothing in this ' +
          'window has been changed. Fix the issuer document so that each key id appears once.',
      );
    }
    byKeyId.set(kid, entry as K);
  }
  return byKeyId;
}

export function toStatus<K extends PublishedKey>(kid: string, record: KeyRecord<K>): KeyStatus {
  return {
    kid,
    state: record.state,
    firstSeenAt: record.firstSeenAt,
    lastPublishedAt: record.lastPublishedAt,
    unpublishedAt: record.unpublishedAt,
    usableUntil: record.usableUntil,
    distrustedAt: record.distrustedAt,
    distrustReason: record.distrustReason,
  };
}
