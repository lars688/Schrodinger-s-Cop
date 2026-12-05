// Shared core library of Schrödinger’s Cop: capture, attribution and classification
// in one place, used by the browser extension and by the pipeline gate runner
// (GATE-02). Nothing in here touches chrome.* or node:* APIs.

export * from './version.js';
export * from './util.js';
export * from './psl.js';
export * from './classify.js';
export * from './state.js';
export * from './roles.js';
export * from './verdict.js';
export * from './priority.js';
export * from './agility.js';
export * from './ownership.js';
export * from './page-observer.js';
export * from './capture.js';
export * from './controller.js';
export * from './protocol.js';
export * from './attribution.js';
export * from './inventory.js';
export * from './recording.js';
export * from './x509.js';
export * from './journey.js';
export * from './compare.js';
// CSP, work package 6. Named one by one, with a csp prefix where the name in csp/ has
// none, so that no name here can collide with a star export of another module.
export {
  CSP_DISPOSITION, CSP_SOURCE, CSP_NONCE_PLACEHOLDER, CSP_STATUS, CSP_LINK, CSP_EVALUATOR, CSP_SEVERITIES, CSP_DIRECTIVE_FALLBACKS,
  cspStatus, parsePolicy as cspParsePolicy, parsePolicyList as cspParsePolicyList, governingDirective as cspGoverningDirective,
  latentHosts as cspLatentHosts, evaluatePolicy as cspEvaluatePolicy, linkKind as cspLinkKind,
} from './csp/index.js';
export { CSP_LINK_TEXT, CSP_STATUS_TEXT, CSP_GRADE, CSP_GRADE_TEXT, CSP_GRADE_REASON_TEXT, cspGradeOf, applyCspLens } from './csp/lens.js';
export * from './outcome.js';
export * from './export/sbom.js';
export { RULESET } from './data/ruleset.js';
export { CATALOGUE } from './data/catalogue.js';
export * from './data/tls-names.js';
// Policy pack (WP10). normaliseGroupName is also re-exported by tls-names.js; it is the same
// binding, so the two star exports do not collide.
export * from './crypto-policy.js';
export {
  LIMITS_STATEMENT, SENSITIVITY_NOTICE, csvCell, toCsv, RESOURCE_CSV_HEADER, ENDPOINT_CSV_HEADER,
  resourceRows, endpointRows, resourceCsv, endpointCsv, evidenceReasonText,
} from './export/csv.js';
export * from './export/cbom.js';
export { toCycloneDx17, cipherSuiteName, serialNumberFor } from './export/cbom-1.7.js';
export * from './export/native.js';
export * from './export/filenames.js';
export * from './export/playwright.js';
export * from './export/gate-bundle.js';
export * from './gate/baseline.js';
export * from './gate/evaluate.js';
export * from './gate/report.js';
