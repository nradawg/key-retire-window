# key-retire-window

A verification keyset that treats "the issuer stopped publishing this key" and "this key was stolen" as two different events, because they need opposite retention.

```ts
import { KeyRetireWindow } from 'key-retire-window';

const keys = new KeyRetireWindow({
  maxTokenLifetimeMs: 60 * 60_000,      // the longest token this verifier accepts
  clockSkewMs: 2 * 60_000,              // how far ahead the issuer's clock may run
  expectedRotationOverlapMs: 10 * 60_000,
  negativeCacheTtlMs: 30_000,           // must be shorter than the overlap. See below.
  minRefreshIntervalMs: 5_000,
  fetchPublishedKeys: async () => (await getJwks()).keys.map(toPublishedKey),
});

const resolved = await keys.resolveWithRefresh(header.kid, { tokenExpiresAt: claims.exp * 1000 });

switch (resolved.outcome) {
  case 'usable':
    return verify(token, resolved.key);       // published, or inside its retirement window
  case 'distrusted':
  case 'retired':
  case 'lifetime-exceeded':
  case 'unknown':
    log.warn(resolved.reason);                // a full sentence, not a code
    return reject();
}
```

When the issuer withdraws a key, `resolve` keeps returning `usable` for it until the longest token it could have signed has expired. When you call `distrust`, it stops in the same millisecond, including for tokens it signed an hour earlier.

## Replacing the keyset on every refresh is one line and wrong

Almost every JWKS client is built on this:

```ts
this.keys = new Map(published.map((k) => [k.kid, k]));
```

Follow one token through a rotation. At 09:59:30 the issuer signs a token with `signing-2023`, valid for an hour, so it expires at 10:59:30. At 10:00:00 the issuer rotates and publishes only `signing-2024`. Your next refresh lands at 10:00:07 and the line above deletes `signing-2023`.

That token is now dead. It is inside its own lifetime, it was signed by a key that was legitimately published when it was signed, and it will be presented for another fifty five minutes. Every request carrying it fails as an unknown key id. So does every other token minted in the hour before the rotation, which for a busy issuer is most of the tokens in circulation.

Nothing about this shows up in staging, because staging does not rotate. The first time the code path runs at all is in production, and it runs once per rotation for as long as the longest token lives.

The key was withdrawn from the published set. It was not withdrawn from the tokens already in flight, and the published set never claimed otherwise: publication says "you may still need this to verify", and an issuer that has stopped signing with a key is still expecting you to accept the tokens it already signed.

## Widening the cache TTL fixes the wrong half

The reflexive fix is to stop refreshing so eagerly. Cache the keyset for an hour, and `signing-2023` survives long enough for its tokens to drain.

It works, and it is the wrong direction, because the same delay is now attached to the case where delay is the entire problem.

A key is found in a build log at 14:00. You pull it from the published set at 14:01. Every verifier with a one hour cache keeps accepting signatures from the stolen key until its cache happens to expire, somewhere between 14:01 and 15:01, and the tokens it accepts may have been minted by whoever took the key. The mitigation you reached for to smooth out rotations has made revocation slowest in the one case where it must be instant.

The two events are not two intensities of the same thing:

| | unpublished | distrusted |
| --- | --- | --- |
| what happened | the issuer rotated on schedule | the private key is in someone else's hands |
| existing tokens | legitimate, still inside their lifetime | possibly minted by the attacker |
| correct retention | max accepted lifetime plus skew | none, and reject what it already signed |
| who decides | the issuer, by not listing it | you, by calling `distrust` |

So they are separate transitions here. Leaving the published set starts a timer. `distrust` does not.

```ts
keys.applyPublishedSet([signing2024]);        // signing-2023 enters its window
keys.resolve('signing-2023').outcome;         // 'usable', for another 62 minutes

keys.distrust('signing-2023', { reason: 'exported from a backup' });
keys.resolve('signing-2023').outcome;         // 'distrusted', immediately
```

The distrust also outlives the key itself. A distrusted key id is kept as a tombstone, and if the issuer publishes it again, the republication is refused and reported rather than applied. An issuer putting a revoked key back in its keyset is either a rollback that has not caught up or the compromise itself talking, and neither is a reason to bring the key back. Tombstones are never evicted to make room: `distrust` refuses when it is full rather than forgetting an older one, because a forgotten tombstone is exactly the state in which republication would work.

## The retirement horizon belongs to the moment the key left

The horizon is `unpublishedAt + maxTokenLifetimeMs + clockSkewMs`, fixed when the key first goes missing.

The near miss is recomputing it. A poller running every minute against a key that has been gone for a while will notice it is still gone, and code that writes `usableUntil = now + retentionMs` on each pass pushes the horizon forward by a minute every minute. The key never retires. The test that catches this polls ninety times across a sixty two minute retention and asserts the key is dead at the end.

`unpublishedAt` is the moment this window observed the key missing, not the moment the issuer removed it, so it is always at or after the truth. That error runs in the safe direction: it lengthens the window rather than shortening it.

## The refresh path is driven by a string nobody has verified

Refreshing when you see an unknown key id is the right behavior, and it is also the cheapest denial of service in any JWKS client, because the key id comes out of an unverified JOSE header. `resolveWithRefresh` puts four things between that string and a network call.

**A key id this window already holds never triggers a fetch**, whatever state it is in. Distrusted and retired are settled answers that no issuer response can change, so replaying one revoked token in a loop produces no traffic at all.

**Concurrent misses collapse onto one fetch.** Twenty five simultaneous requests carrying a newly published key id produce one request to the issuer.

**A global cooldown bounds the rate.** It is global rather than per key id because the key id is attacker chosen and a per key id limit is bypassed by varying it. It starts at the attempt, not at a successful result, since an issuer that is down is exactly when a retry storm does the most damage.

**A negative cache remembers that a refresh looked and found nothing**, and its duration is checked against the rotation overlap at construction:

```ts
new KeyRetireWindow({ negativeCacheTtlMs: 10 * 60_000, expectedRotationOverlapMs: 10 * 60_000 });
// ConfigurationError: ... The negative entry records that a key id was looked for and not
// found. During a rotation the issuer publishes a key before it signs with it, so a probe
// that lands in that gap correctly finds nothing. If the entry outlives the overlap, the
// first request carrying the new key id suppresses refreshes past the moment the issuer
// starts signing with it, and every request until the entry expires fails on a key that
// was published all along.
```

Two subtler rules govern when an entry is written at all.

A failed fetch never writes one. The entry means "the issuer does not publish this key id", and a timeout says nothing about the issuer's keyset. Recording it as absence would keep the key failing for the whole negative duration after the issuer recovered.

A caller that joined an in flight fetch only writes one if that fetch started at or after the caller observed the miss. This is the bug the single flight fix quietly introduces: the fetch you joined may have been sent before the issuer published the key, and caching its result as absence poisons precisely the key id every request is asking about in the middle of a rotation. When the fetch predates the miss, the caller learns nothing and tries again after the cooldown, which is the honest answer.

## Ambiguity is refused, not resolved

Reconciliation is transactional. A keyset that cannot be read leaves the window exactly as it was, so the previously published keys stay in force rather than a refresh being half applied.

**A key id published twice in one keyset** is a `KeySetFormatError`. The two entries disagree about which key the id names, and resolving it by array order verifies tokens against whichever one happened to come last.

**A key id republished with different material** is a `KeyMaterialConflictError`. Tokens signed with the material already held are probably still in circulation, and tokens signed with the new material may already be arriving. Accepting either one rejects the other, and this process has no information that would make that a decision rather than a coin flip.

**A token whose `exp` is past what the key could have signed** comes back as `lifetime-exceeded` rather than being verified. For a published key the ceiling is `now + maxTokenLifetimeMs + clockSkewMs`. For a retiring key it is the retirement horizon itself, since the last possible signing moment has already passed.

Configuration is checked the same way. A `retentionMs` shorter than `maxTokenLifetimeMs + clockSkewMs` is refused, because it rejects tokens this verifier's own policy calls valid. A `minRefreshIntervalMs` longer than `negativeCacheTtlMs` is refused, because the global cooldown would outlast the per key id entry and the duration you configured would never be the constraint that actually applied.

Errors from the issuer or from your own configuration throw. Anything derived from a token header returns a refusal object instead, since an exception per request hands any caller a denial of service against the verifier. Every refusal carries a full sentence `reason`, because "unknown key id" cannot tell a rotation from an attack from a wrong endpoint.

## Known limitations

**An issuer that signs with a key it has already unpublished defeats the window.** The horizon is measured from when the key left the published set. If the issuer keeps signing after that, which happens during a botched rotation, tokens can outlive the horizon. This is unfixable from the verifier's side: the whole calculation depends on publication meaning what it says.

**`maxTokenLifetimeMs` is a single current value, not a history.** If you shorten the accepted lifetime, tokens minted under the old longer policy are still in circulation and the shortened retention will not cover them. Keep the old value until the last token minted under it has expired.

**Restoring a key is trusted unconditionally.** A key that reappears in the published set goes back to fully published, even after its window has elapsed. This is what makes a CDN serving one stale shard harmless, and it also means an issuer that republishes a retired key by mistake gets that key back. Only `distrust` is protected against republication.

**Nothing here checks the algorithm.** `PublishedKey` carries whatever fields you put on it and hands them back untouched, but this window never inspects an `alg` and never binds a key to one. Algorithm confusion is a real attack and it needs its own pin, on your side of the call.

**Key identity is a string comparison.** `material` is whatever stable serialization you pass, and conflicts are detected by comparing those strings. Two different canonicalizations of the same key look like a conflict, and the same bytes under two encodings look identical. Serialize consistently.

**Retirement horizons are wall clock.** A large backward jump in the system clock can push a retired key back inside its window. `clockSkewMs` covers issuer skew, not local clock steps.

## Test

```bash
npm install
npm test   # 92 tests: rotation windows, immediate distrust, refresh gating, malformed keysets
```

The suite is written against the failure modes rather than the API. Replacing the reconcile with the one line map swap fails fifteen of them; giving `distrust` a grace window fails fifteen; recomputing the horizon on every poll fails two; caching a joined stale fetch as absence fails one.

## License

MIT
