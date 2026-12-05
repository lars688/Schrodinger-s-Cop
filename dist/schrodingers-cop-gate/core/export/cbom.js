// CBOM export entry point. The mapper sits behind a version switch (EXP-09), so a
// CycloneDX 2.0 mapper can be added here without touching capture or classification.

import { toCycloneDx17, serialNumberFor } from './cbom-1.7.js';

export const CBOM_MAPPERS = Object.freeze({
  '1.7': toCycloneDx17,
});

export const DEFAULT_CBOM_VERSION = '1.7';

/**
 * @param {{meta: object, inventory: object, resources: object[]}} recording
 * @param {{specVersion?: string, fullUrls?: boolean, timestamp?: string, serialNumber?: string}} [options]
 */
export function toCbom(recording, options = {}) {
  const specVersion = options.specVersion ?? DEFAULT_CBOM_VERSION;
  const mapper = CBOM_MAPPERS[specVersion];
  if (!mapper) throw new Error(`No CBOM mapper for CycloneDX ${specVersion}. Available: ${Object.keys(CBOM_MAPPERS).join(', ')}`);
  return mapper(recording, {
    fullUrls: Boolean(options.fullUrls),
    timestamp: options.timestamp ?? new Date().toISOString(),
    serialNumber: options.serialNumber ?? serialNumberFor(recording.meta.id),
    ruleSet: options.ruleSet,
  });
}

export function cbomJson(recording, options = {}) {
  return `${JSON.stringify(toCbom(recording, options), null, 2)}\n`;
}
