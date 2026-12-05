// Content Security Policy, declared versus observed (work package 6).
//
//   parse.js     parse and sanitise a policy (decision D9)
//   match.js     governing directive and source matcher, CSP Level 3
//   status.js    request status, latent hosts, weak links
//   evaluate.js  findings per policy from the vendored CSP Evaluator (decision D8)
//
// Every exported name starts with csp or CSP_ where it could clash with a name of
// another core module, so this file can be re-exported from ../index.js.

export {
  CSP_DISPOSITION, CSP_SOURCE, CSP_NONCE_PLACEHOLDER, CSP_HASH_ALGORITHMS, cspHashPlaceholder,
  parsePolicy, parsePolicyList, sanitiseSourceExpression, serialisePolicy,
} from './parse.js';
export {
  CSP_DIRECTIVE_FALLBACKS, governingDirective, isRequestDirective, parseSourceExpression,
  schemePartMatches, sourceMatchesUrl, requestUrlForCsp,
} from './match.js';
export { CSP_STATUS, CSP_LINK, cspStatus, latentHosts, linkKind } from './status.js';
export { CSP_EVALUATOR, CSP_SEVERITIES, evaluatePolicy } from './evaluate.js';
