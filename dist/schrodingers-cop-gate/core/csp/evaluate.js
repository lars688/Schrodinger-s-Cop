// Findings on a policy, from Google's CSP Evaluator (work package 6, decision D8).
//
// The evaluator runs locally, from the copy in ../vendor/csp-evaluator.js; nothing is
// sent to csp-evaluator.withgoogle.com or anywhere else. It judges a policy on its own,
// per document: there is no CSP grade per resource host.
//
// Two inputs are accepted:
//
//   - a sanitised policy from parsePolicy, which is what a recording stores. Nonce and
//     hash values are placeholders there, so for the evaluator they are replaced by a
//     well-formed stand-in. The checks on nonce length and nonce characters therefore
//     cannot fire on a stored policy;
//   - the raw text of one policy, for the moment of capture, before it is sanitised.
//     All checks run. The findings are sanitised the same way, so no nonce or hash value
//     leaves this function either way.

import { CspEvaluator, CspParser, DEFAULT_CHECKS, STRICTCSP_CHECKS, Severity, Type, CSP_EVALUATOR_PACKAGE } from '../vendor/csp-evaluator.js';
import { CSP_HASH_ALGORITHMS, CSP_NONCE_PLACEHOLDER, cspHashPlaceholder, sanitiseSourceExpression, serialisePolicy } from './parse.js';

/** Name and version of the evaluator in use, for exports and the bill of materials. */
export const CSP_EVALUATOR = Object.freeze({ name: CSP_EVALUATOR_PACKAGE.name, version: CSP_EVALUATOR_PACKAGE.version });

// Stand-ins long enough and well-formed enough that the evaluator has nothing to say
// about the value itself. They never leave this file.
const STAND_IN_NONCE = '\'nonce-c3RhbmRpbmdpbm5vbmNl\'';
const standInHash = (algorithm) => `'${algorithm}-${'A'.repeat(algorithm === 'sha256' ? 43 : algorithm === 'sha384' ? 64 : 86)}${algorithm === 'sha384' ? '' : '='}'`;
const FROM_STAND_IN = new Map([
  [STAND_IN_NONCE, CSP_NONCE_PLACEHOLDER],
  ...CSP_HASH_ALGORITHMS.map((a) => [standInHash(a), cspHashPlaceholder(a)]),
]);

/** Enum names of the evaluator as lower-case words with hyphens: HIGH_MAYBE becomes high-maybe. */
const enumName = (table, value) => (typeof table[value] === 'string' ? table[value].toLowerCase().replaceAll('_', '-') : String(value));

/** Severity names, most severe first, as the evaluator orders them. */
export const CSP_SEVERITIES = Object.freeze(
  Object.values(Severity).filter((v) => typeof v === 'number').sort((a, b) => a - b).map((v) => enumName(Severity, v)),
);

// Nonce and hash values that might appear in a finding's text or value.
const SECRET_IN_TEXT = /'(nonce|sha256|sha384|sha512)-[^'\s]*'/gi;
const sanitiseText = (text) => String(text ?? '').replace(SECRET_IN_TEXT, (_, kind) => (kind.toLowerCase() === 'nonce' ? CSP_NONCE_PLACEHOLDER : cspHashPlaceholder(kind.toLowerCase())));

/**
 * Evaluates one policy with the vendored CSP Evaluator, running its default checks
 * and its strict-CSP checks.
 * @param {{directives: Record<string, string[]>}|string} policy a sanitised policy, or
 *   the raw text of one policy at capture time
 * @returns {Array<{severity: string, directive: string, type: string, description: string, value?: string}>}
 *   most severe first. severity is one of CSP_SEVERITIES; type is the evaluator's
 *   finding type, for example script-unsafe-inline.
 */
export function evaluatePolicy(policy) {
  let text;
  if (typeof policy === 'string') {
    text = policy;
  } else {
    const swapped = { directives: {} };
    for (const [name, values] of Object.entries(policy?.directives ?? {})) {
      swapped.directives[name] = values.map((v) => {
        if (v === CSP_NONCE_PLACEHOLDER) return STAND_IN_NONCE;
        const hash = CSP_HASH_ALGORITHMS.find((a) => v === cspHashPlaceholder(a));
        return hash ? standInHash(hash) : v;
      });
    }
    text = serialisePolicy(swapped);
  }
  const parsed = new CspParser(text).csp;
  const findings = new CspEvaluator(parsed).evaluate(undefined, [...DEFAULT_CHECKS, ...STRICTCSP_CHECKS]);
  // The evaluator reports some findings once per check that computes the effective
  // policy; the same finding is kept once.
  const seen = new Set();
  return findings
    .map((f, order) => ({ f, order }))
    .sort((a, b) => a.f.severity - b.f.severity || a.order - b.order)
    .map(({ f }) => {
      const out = {
        severity: enumName(Severity, f.severity),
        directive: f.directive ?? '',
        type: enumName(Type, f.type),
        description: sanitiseText(f.description),
      };
      if (f.value) out.value = FROM_STAND_IN.get(f.value) ?? sanitiseText(sanitiseSourceExpression(f.value, f.directive));
      return out;
    })
    .filter((out) => {
      const key = JSON.stringify(out);
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
}
