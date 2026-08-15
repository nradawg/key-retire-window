/**
 * Every refusal in this module throws. There is no "log a warning and carry on"
 * path for the conditions below.
 *
 * WHY: this library exists because the failure it prevents is silent. A keyset
 * that quietly guesses which of two answers the caller wanted produces either a
 * wave of 401s or a window in which a compromised key still verifies, and both
 * of those look like normal operation from the outside. A thrown error is the
 * only signal that cannot be ignored by omission.
 *
 * The distinction that decides throw versus return: input that came from the
 * issuer or from the application's own configuration throws, because a mistake
 * there is a bug that should stop the program. Input that came out of an
 * unverified token header never throws, because an attacker controls it and an
 * exception per request is a denial of service. Those paths return a refusal
 * object instead. See the Resolution type in window.ts.
 */
export class KeyRetireError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = new.target.name;
    this.code = code;
  }
}

/**
 * The options handed to the constructor do not describe a keyset that can be
 * both safe and useful. Every message names the two settings that conflict,
 * because the fix is almost always to change one of them rather than the one
 * the caller was looking at.
 */
export class ConfigurationError extends KeyRetireError {
  constructor(message: string) {
    super('configuration', message);
  }
}

/**
 * A published keyset could not be read: wrong shape, a key id that cannot be
 * used as an identifier, or two entries claiming the same key id.
 */
export class KeySetFormatError extends KeyRetireError {
  constructor(message: string) {
    super('keyset-format', message);
  }
}

/**
 * The issuer published a key id that this window already holds, carrying
 * different key material. One of the two is not the key the tokens were signed
 * with, and there is no way to tell which from inside this process.
 */
export class KeyMaterialConflictError extends KeyRetireError {
  readonly keyId: string;

  constructor(keyId: string, message: string) {
    super('key-material-conflict', message);
    this.keyId = keyId;
  }
}

/**
 * More keys have been distrusted than the window is configured to remember.
 *
 * WHY this refuses instead of evicting the oldest tombstone: forgetting that a
 * key was distrusted is exactly the state in which the issuer republishing it
 * would bring it back to life. Refusing keeps a compromised key dead and turns
 * the capacity problem into an operator decision.
 */
export class DistrustCapacityError extends KeyRetireError {
  readonly limit: number;

  constructor(limit: number, message: string) {
    super('distrust-capacity', message);
    this.limit = limit;
  }
}

/**
 * The clock returned something that is not a usable millisecond timestamp.
 *
 * WHY this is its own error: a NaN flowing out of a clock makes every
 * comparison against a retirement horizon false, so nothing ever retires and
 * nothing ever looks wrong. Catching it at the boundary turns a silent policy
 * failure into a loud local one.
 */
export class ClockError extends KeyRetireError {
  constructor(message: string) {
    super('clock', message);
  }
}

/**
 * Renders an untrusted key id for inclusion in an error message or a refusal
 * reason.
 *
 * WHY: key ids arrive in an unverified token header, so they reach log lines
 * and error strings under attacker control. Non printable bytes are replaced
 * and the result is clipped, so a crafted key id cannot forge log structure or
 * flood a log line. The original length is kept because it is often the thing
 * that explains the refusal.
 */
export function describeKeyId(keyId: unknown): string {
  if (typeof keyId !== 'string') {
    return `a value of type ${typeof keyId}`;
  }
  if (keyId.length === 0) {
    return 'an empty string';
  }
  let printable = '';
  for (const char of keyId) {
    const code = char.codePointAt(0) ?? 0;
    printable += code >= 0x20 && code <= 0x7e ? char : '?';
  }
  if (printable.length > 48) {
    return `"${printable.slice(0, 48)}" (clipped from ${keyId.length} characters)`;
  }
  return `"${printable}"`;
}

/** Renders a thrown value for a refusal reason without assuming it is an Error. */
export function describeThrown(thrown: unknown): string {
  if (thrown instanceof Error) {
    return `${thrown.name}: ${thrown.message}`;
  }
  return `a non Error value of type ${typeof thrown}`;
}
