export { KeyRetireWindow } from './window.js';
export type {
  DistrustResult,
  PublishedKeyFetcher,
  ReconcileReport,
  RefreshableOptions,
  RefreshAdvice,
  ResolveOptions,
  Resolution,
  SuppressionCause,
  WindowStats,
} from './window.js';

export { MAX_DURATION_MS, normalizeOptions, readClock } from './config.js';
export type { KeyRetireWindowOptions, NormalizedConfig } from './config.js';

export { checkKeyId, readPublishedSet } from './keys.js';
export type { KeyIdCheck, KeyRecord, KeyState, KeyStatus, PublishedKey } from './keys.js';

export {
  ClockError,
  ConfigurationError,
  DistrustCapacityError,
  KeyMaterialConflictError,
  KeyRetireError,
  KeySetFormatError,
  describeKeyId,
  describeThrown,
} from './errors.js';
