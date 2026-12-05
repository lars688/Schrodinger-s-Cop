// Parsing and sanitising Content Security Policies (work package 6, decision D9).
//
// A policy is a response header value, and the product's privacy rule is that header
// values are never persisted. D9 makes one exception: the parsed policy may be stored,
// as directive names and source expressions, after two kinds of value are taken out:
//
//   - nonce and hash values, which are per-response secrets or fingerprints of inline
//     code. They become the placeholders 'nonce-…' and 'sha256-…' (the algorithm stays,
//     because it says something about the policy; the value says nothing useful);
//   - the query string and fragment of report addresses (report-uri), which often carry
//     a customer or project key. Credentials in such an address are removed as well.
//
// The raw header string never leaves this module: parsePolicy returns only the
// sanitised structure, and nothing keeps a reference to the text it was given.
//
// Parsing follows CSP Level 3, section 2.2 ("parse a serialized CSP"): directives are
// split on ";", the name is lowercased, a name seen twice keeps its first value, and
// a serialized list of policies is split on ",".

/** Placeholders that replace a nonce or hash value. The ellipsis is U+2026. */
export const CSP_NONCE_PLACEHOLDER = '\'nonce-…\'';
export const CSP_HASH_ALGORITHMS = Object.freeze(['sha256', 'sha384', 'sha512']);
export const cspHashPlaceholder = (algorithm) => `'${algorithm}-…'`;

/** How a policy was delivered and whether it is enforced. */
export const CSP_DISPOSITION = Object.freeze({ ENFORCE: 'enforce', REPORT: 'report' });
export const CSP_SOURCE = Object.freeze({ HEADER: 'header', META: 'meta' });

// A <meta http-equiv> policy cannot use these (CSP Level 3, section 3.3); browsers
// ignore them there, so they are dropped rather than shown as if they had an effect.
const IGNORED_IN_META = new Set(['report-uri', 'report-to', 'frame-ancestors', 'sandbox']);

// Keywords are case-insensitive in the grammar; storing them in one case keeps the
// matcher and the evaluator simple.
const KEYWORD = /^'[a-z-]+'$/i;
const NONCE = /^'nonce-/i;
const HASH = /^'(sha256|sha384|sha512)-/i;
const DIRECTIVE_NAME = /^[a-z0-9-]+$/;

/** Removes userinfo, query and fragment from an address in report-uri. Works on relative addresses too. */
function sanitiseReportAddress(value) {
  let out = value.replace(/[?#].*$/s, '');
  out = out.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/@]*@/i, '$1');
  return out;
}

/**
 * One source expression as it may be stored: nonce and hash values replaced, keywords
 * in lower case, any query or fragment removed (the source grammar has neither, and
 * Chrome ignores a query in a source expression).
 * @param {string} value
 * @param {string} [directive]
 * @returns {string}
 */
export function sanitiseSourceExpression(value, directive = '') {
  if (directive === 'report-uri') return sanitiseReportAddress(value);
  if (NONCE.test(value)) return CSP_NONCE_PLACEHOLDER;
  const hash = HASH.exec(value);
  if (hash) return cspHashPlaceholder(hash[1].toLowerCase());
  if (KEYWORD.test(value)) return value.toLowerCase();
  if (/^[a-z][a-z0-9+.-]*:$/i.test(value)) return value.toLowerCase();
  return value.replace(/[?#].*$/s, '');
}

/**
 * Parses one serialized policy into its sanitised form.
 * @param {string} text the value of one Content-Security-Policy header, one policy of
 *   a comma-separated list, or the content of a <meta http-equiv> element
 * @param {{disposition?: 'enforce'|'report', source?: 'header'|'meta'}} [options]
 * @returns {{disposition: string, source: string, directives: Record<string, string[]>}}
 */
export function parsePolicy(text, options = {}) {
  const disposition = options.disposition === CSP_DISPOSITION.REPORT ? CSP_DISPOSITION.REPORT : CSP_DISPOSITION.ENFORCE;
  const source = options.source === CSP_SOURCE.META ? CSP_SOURCE.META : CSP_SOURCE.HEADER;
  const directives = {};
  for (const token of String(text ?? '').split(';')) {
    const parts = token.trim().split(/[\t\n\f\r ]+/).filter(Boolean);
    if (!parts.length) continue;
    const name = parts[0].toLowerCase();
    if (!DIRECTIVE_NAME.test(name)) continue;
    // A repeated directive is ignored; the first one counts (CSP3 2.2.1, step 2.5).
    if (Object.hasOwn(directives, name)) continue;
    if (source === CSP_SOURCE.META && IGNORED_IN_META.has(name)) continue;
    const values = [];
    for (const raw of parts.slice(1)) {
      const value = sanitiseSourceExpression(raw, name);
      if (value && !values.includes(value)) values.push(value);
    }
    directives[name] = values;
  }
  return { disposition, source, directives };
}

/**
 * Parses a header value that may hold several policies. Chrome joins repeated headers
 * with a line break, and the specification separates policies with a comma; both
 * separate policies here. Empty policies are left out.
 * @param {string} text
 * @param {{disposition?: 'enforce'|'report', source?: 'header'|'meta'}} [options]
 * @returns {Array<{disposition: string, source: string, directives: Record<string, string[]>}>}
 */
export function parsePolicyList(text, options = {}) {
  return String(text ?? '').split(/[,\n]/)
    .map((part) => parsePolicy(part, options))
    .filter((policy) => Object.keys(policy.directives).length > 0);
}

/**
 * Writes a parsed policy back as text, for the evaluator. The placeholders stay
 * placeholders; evaluate.js swaps them before it hands the text on.
 * @param {{directives: Record<string, string[]>}} policy
 * @returns {string}
 */
export function serialisePolicy(policy) {
  return Object.entries(policy?.directives ?? {})
    .map(([name, values]) => [name, ...values].join(' '))
    .join('; ');
}
