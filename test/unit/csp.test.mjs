// Unit tests of work package 6 of the improvement brief: CSP evaluation and declared
// versus observed.
//
// Acceptance (brief, WP6): the source matcher has tests for wildcard subdomains,
// schemes, ports, paths and 'self'; a document without CSP marks all its endpoints
// broadly-allowed; no CSP grade is shown per resource host (the evaluator works on a
// policy, never on a host).

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  CSP_EVALUATOR, CSP_NONCE_PLACEHOLDER, CSP_STATUS, cspStatus, evaluatePolicy, governingDirective, latentHosts, linkKind,
  parsePolicy, parsePolicyList, parseSourceExpression, requestUrlForCsp, sourceMatchesUrl,
} from '../../extension/core/csp/index.js';
import { CSP_EVALUATOR_PACKAGE } from '../../extension/core/vendor/csp-evaluator.js';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const DOC = 'https://www.example.com/page';
const self = new URL(DOC);

/** Does a single source expression match a URL, seen from DOC (or another document)? */
const matches = (expression, url, documentUrl = DOC) => sourceMatchesUrl(parseSourceExpression(expression), requestUrlForCsp(url), new URL(documentUrl));
const status = (policyText, url, type, options = {}) => cspStatus({ url, type }, policyText == null ? [] : parsePolicyList(policyText, options), { documentUrl: options.documentUrl ?? DOC });

test('matcher: wildcard subdomains match below the domain, never the domain itself', () => {
  assert.equal(matches('*.example.com', 'https://cdn.example.com/a.js'), true);
  assert.equal(matches('*.example.com', 'https://a.b.example.com/a.js'), true);
  assert.equal(matches('*.example.com', 'https://example.com/a.js'), false);
  assert.equal(matches('*.example.com', 'https://badexample.com/a.js'), false);
  assert.equal(matches('*.example.com', 'https://example.com.evil.test/a.js'), false);
  assert.equal(matches('https://*.EXAMPLE.com', 'https://CDN.example.COM/'), true, 'hosts compare without case');
  assert.equal(matches('cdn.example.com', 'https://cdn.example.com/'), true);
  assert.equal(matches('cdn.example.com', 'https://www.cdn.example.com/'), false, 'a host without wildcard matches exactly');
});

test('matcher: schemes, with the secure upgrade and without data:, blob: and filesystem: under *', () => {
  assert.equal(matches('https:', 'https://anything.test/'), true);
  assert.equal(matches('https:', 'http://anything.test/'), false);
  assert.equal(matches('http:', 'https://anything.test/'), true, 'http: also allows its https upgrade');
  assert.equal(matches('data:', 'data:image/png;base64,AAAA'), true);
  assert.equal(matches('*', 'https://anything.test/'), true);
  assert.equal(matches('*', 'http://anything.test/'), true);
  assert.equal(matches('*', 'data:image/png;base64,AAAA'), false);
  assert.equal(matches('*', 'blob:https://www.example.com/0b0a'), false);
  assert.equal(matches('*', 'filesystem:https://www.example.com/temporary/a'), false);
  // A host source with a scheme
  assert.equal(matches('http://cdn.test', 'https://cdn.test/'), true, 'http host source matches https');
  assert.equal(matches('https://cdn.test', 'http://cdn.test/'), false, 'no downgrade');
  // Without a scheme, the expression takes the document's scheme.
  assert.equal(matches('cdn.test', 'https://cdn.test/'), true);
  assert.equal(matches('cdn.test', 'http://cdn.test/'), false, 'https document: scheme-less source does not match http');
  assert.equal(matches('cdn.test', 'https://cdn.test/', 'http://www.example.com/'), true, 'http document: scheme-less source matches the upgrade');
  // WebSockets are matched as http(s).
  assert.equal(matches('wss://live.test', 'wss://live.test/socket'), true);
  assert.equal(matches('https://live.test', 'wss://live.test/socket'), true);
  assert.equal(matches('https:', 'wss://live.test/socket'), true);
  assert.equal(matches('ws://live.test', 'wss://live.test/socket'), true);
  assert.equal(matches('https://live.test', 'ws://live.test/socket'), false);
});

test('matcher: ports, default and explicit, * and the 80 to 443 upgrade', () => {
  assert.equal(matches('https://cdn.test', 'https://cdn.test:443/'), true, '443 is the default for https');
  assert.equal(matches('https://cdn.test', 'https://cdn.test:8443/'), false);
  assert.equal(matches('https://cdn.test:8443', 'https://cdn.test:8443/'), true);
  assert.equal(matches('https://cdn.test:8443', 'https://cdn.test/'), false);
  assert.equal(matches('https://cdn.test:*', 'https://cdn.test:9999/'), true);
  assert.equal(matches('https://cdn.test:*', 'https://cdn.test/'), true);
  assert.equal(matches('http://cdn.test:80', 'https://cdn.test/'), true, 'port 80 matches its https upgrade');
  assert.equal(matches('cdn.test:443', 'https://cdn.test/'), true);
});

test('matcher: paths, exact unless they end in /', () => {
  assert.equal(matches('https://cdn.test/js/app.js', 'https://cdn.test/js/app.js'), true);
  assert.equal(matches('https://cdn.test/js/app.js', 'https://cdn.test/js/app.js?v=2'), true, 'the query is not part of the path');
  assert.equal(matches('https://cdn.test/js/app.js', 'https://cdn.test/js/app.js/x'), false);
  assert.equal(matches('https://cdn.test/js/app.js', 'https://cdn.test/js/other.js'), false);
  assert.equal(matches('https://cdn.test/js/', 'https://cdn.test/js/app.js'), true);
  assert.equal(matches('https://cdn.test/js/', 'https://cdn.test/js/lib/x.js'), true);
  assert.equal(matches('https://cdn.test/js/', 'https://cdn.test/jsx/app.js'), false);
  assert.equal(matches('https://cdn.test/js', 'https://cdn.test/js/app.js'), false, 'without the slash the path is exact');
  assert.equal(matches('https://cdn.test/', 'https://cdn.test/anything/at/all'), true);
  assert.equal(matches('https://cdn.test/a%20b/', 'https://cdn.test/a b/c.js'), true, 'paths compare percent-decoded');
});

test("matcher: 'self', same origin and the https and wss upgrades", () => {
  assert.equal(matches("'self'", 'https://www.example.com/a.js'), true);
  assert.equal(matches("'self'", 'https://www.example.com:443/a.js'), true);
  assert.equal(matches("'self'", 'wss://www.example.com/socket'), true);
  assert.equal(matches("'self'", 'http://www.example.com/a.js'), false, 'no downgrade');
  assert.equal(matches("'self'", 'https://example.com/a.js'), false, 'another host');
  assert.equal(matches("'self'", 'https://cdn.www.example.com/a.js'), false, 'a subdomain is another origin');
  assert.equal(matches("'self'", 'https://www.example.com:8443/a.js'), false, 'another port');
  assert.equal(matches("'SELF'", 'https://www.example.com/a.js'), true, 'keywords ignore case');
  const http = 'http://www.example.com/';
  assert.equal(matches("'self'", 'https://www.example.com/a.js', http), true, 'http document: https upgrade allowed');
  assert.equal(matches("'self'", 'ws://www.example.com/socket', http), true, 'http document: ws allowed');
  assert.equal(matches("'self'", 'http://www.example.com:8080/', http), false);
});

test("matcher: 'none', keywords, nonces and hashes match no URL; IP literals follow CSP3", () => {
  for (const expression of ["'none'", "'unsafe-inline'", "'strict-dynamic'", "'nonce-abc'", "'sha256-abc'", 'not a source']) {
    assert.equal(sourceMatchesUrl(parseSourceExpression(expression), new URL('https://www.example.com/'), self), false, expression);
  }
  assert.equal(matches('127.0.0.1', 'https://127.0.0.1/'), true);
  assert.equal(matches('10.0.0.1', 'https://10.0.0.1/'), false);
});

test('governing directive per request type, with the CSP3 fallbacks', () => {
  const only = (text) => parsePolicy(text);
  assert.equal(governingDirective('Script', only("default-src 'self'")), 'default-src');
  assert.equal(governingDirective('Script', only("default-src 'self'; script-src x.test")), 'script-src');
  assert.equal(governingDirective('Script', only("script-src x.test; script-src-elem y.test")), 'script-src-elem');
  assert.equal(governingDirective('Stylesheet', only("style-src x.test")), 'style-src');
  assert.equal(governingDirective('Image', only("default-src 'none'; img-src x.test")), 'img-src');
  assert.equal(governingDirective('Font', only("default-src 'none'")), 'default-src');
  assert.equal(governingDirective('Media', only("media-src x.test")), 'media-src');
  for (const type of ['XHR', 'Fetch', 'EventSource', 'WebSocket', 'Ping']) {
    assert.equal(governingDirective(type, only("default-src 'none'; connect-src x.test")), 'connect-src', type);
    assert.equal(governingDirective(type, only("default-src 'none'")), 'default-src', type);
  }
  assert.equal(governingDirective('Manifest', only("manifest-src x.test")), 'manifest-src');
  // frame-src falls back to child-src, then default-src.
  assert.equal(governingDirective('Document', only("default-src 'none'; child-src x.test; frame-src y.test")), 'frame-src');
  assert.equal(governingDirective('Document', only("default-src 'none'; child-src x.test")), 'child-src');
  assert.equal(governingDirective('Document', only("default-src 'none'")), 'default-src');
  // worker-src falls back to child-src, script-src, default-src.
  assert.equal(governingDirective('worker', only("default-src 'none'; script-src s.test; child-src c.test; worker-src w.test")), 'worker-src');
  assert.equal(governingDirective('worker', only("default-src 'none'; script-src s.test; child-src c.test")), 'child-src');
  assert.equal(governingDirective('worker', only("default-src 'none'; script-src s.test")), 'script-src');
  assert.equal(governingDirective('worker', only("default-src 'none'")), 'default-src');
  // Types CSP does not govern, and a policy without any directive for the type.
  assert.equal(governingDirective('Prefetch', only("default-src 'none'")), null);
  assert.equal(governingDirective('Image', only("script-src 'self'")), null);
});

test('form-action has no fallback to default-src', () => {
  const policy = parsePolicy("default-src 'none'");
  assert.equal(governingDirective('form', policy), null);
  const result = status("default-src 'none'", 'https://forms.other.test/submit', 'form');
  assert.equal(result.status, CSP_STATUS.BROADLY_ALLOWED);
  assert.equal(result.directive, null);
  const restricted = status("default-src 'none'; form-action 'self'", 'https://forms.other.test/submit', 'form');
  assert.equal(restricted.status, CSP_STATUS.NOT_ALLOWED);
  assert.equal(restricted.directive, 'form-action');
  assert.equal(status("form-action 'self'", 'https://www.example.com/submit', 'form').status, CSP_STATUS.ALLOWLISTED);
});

test('a document without CSP marks every request broadly-allowed', () => {
  for (const [url, type] of [['https://cdn.test/a.js', 'Script'], ['https://api.test/v1', 'Fetch'], ['wss://live.test/', 'WebSocket'], ['https://img.test/a.png', 'Image'], ['https://pay.test/', 'Document']]) {
    assert.deepEqual(status(null, url, type), { status: CSP_STATUS.BROADLY_ALLOWED, directive: null, matchedBy: null, reportOnly: null }, type);
  }
  assert.equal(status('', 'https://cdn.test/a.js', 'Script').status, CSP_STATUS.BROADLY_ALLOWED, 'an empty header is no policy');
});

test('the four request statuses', () => {
  const policy = "default-src 'self'; script-src 'self' https://cdn.test; img-src *; connect-src https:; font-src 'none'";
  assert.deepEqual(status(policy, 'https://cdn.test/lib.js', 'Script'), { status: 'allowlisted', directive: 'script-src', matchedBy: 'https://cdn.test', reportOnly: null });
  assert.deepEqual(status(policy, 'https://www.example.com/app.js', 'Script'), { status: 'allowlisted', directive: 'script-src', matchedBy: "'self'", reportOnly: null });
  assert.deepEqual(status(policy, 'https://ads.test/pixel.gif', 'Image'), { status: 'broadly-allowed', directive: 'img-src', matchedBy: '*', reportOnly: null });
  assert.deepEqual(status(policy, 'https://api.test/v1', 'XHR'), { status: 'broadly-allowed', directive: 'connect-src', matchedBy: 'https:', reportOnly: null });
  assert.deepEqual(status(policy, 'https://evil.test/x.js', 'Script'), { status: 'not-allowed', directive: 'script-src', matchedBy: null, reportOnly: null });
  assert.deepEqual(status(policy, 'https://www.example.com/f.woff2', 'Font'), { status: 'not-allowed', directive: 'font-src', matchedBy: null, reportOnly: null });
  assert.equal(status(policy, 'https://www.example.com/m.json', 'Manifest').directive, 'default-src');
  assert.equal(status("script-src https://*", 'https://any.test/a.js', 'Script').status, CSP_STATUS.BROADLY_ALLOWED, 'the host * names no host');
});

test("'strict-dynamic' with a nonce or hash makes script requests delegated", () => {
  const policy = "script-src 'nonce-r4nd0mR4nd0m' 'strict-dynamic' https://cdn.test 'unsafe-inline' https:";
  const script = status(policy, 'https://cdn.test/lib.js', 'Script');
  assert.equal(script.status, CSP_STATUS.DELEGATED, 'the host source is ignored under strict-dynamic');
  assert.equal(script.matchedBy, "'strict-dynamic'");
  assert.equal(status(policy, 'https://anything.test/x.js', 'Script').status, CSP_STATUS.DELEGATED);
  assert.equal(status("script-src 'sha256-abc' 'strict-dynamic'", 'https://x.test/a.js', 'Script').status, CSP_STATUS.DELEGATED);
  assert.equal(status("script-src 'strict-dynamic'", 'https://x.test/a.js', 'Script').status, CSP_STATUS.NOT_ALLOWED, 'strict-dynamic alone allows nothing');
  // Under default-src, strict-dynamic changes scripts only.
  const fallback = "default-src 'nonce-abcdefgh' 'strict-dynamic' https://cdn.test";
  assert.equal(status(fallback, 'https://cdn.test/a.js', 'Script').status, CSP_STATUS.DELEGATED);
  assert.equal(status(fallback, 'https://cdn.test/a.png', 'Image').status, CSP_STATUS.ALLOWLISTED);
  // A nonce without strict-dynamic still allows an external script carrying it.
  const nonceOnly = status("script-src 'nonce-abcdefgh' https://cdn.test", 'https://other.test/a.js', 'Script');
  assert.equal(nonceOnly.status, CSP_STATUS.DELEGATED);
  assert.equal(nonceOnly.matchedBy, CSP_NONCE_PLACEHOLDER);
  assert.equal(status("script-src 'nonce-abcdefgh' https://cdn.test", 'https://cdn.test/a.js', 'Script').status, CSP_STATUS.ALLOWLISTED);
});

test('several enforced policies all apply; Report-Only is kept apart', () => {
  const both = "script-src 'self' https://cdn.test, script-src https://cdn.test/js/";
  assert.equal(status(both, 'https://cdn.test/js/a.js', 'Script').status, CSP_STATUS.ALLOWLISTED);
  assert.equal(status(both, 'https://cdn.test/css/a.js', 'Script').status, CSP_STATUS.NOT_ALLOWED, 'the second policy blocks it');
  assert.equal(status("img-src *\nscript-src 'self'", 'https://cdn.test/a.js', 'Script').status, CSP_STATUS.NOT_ALLOWED, 'repeated headers joined by a line break');

  const policies = [
    parsePolicy("script-src 'self' https://cdn.test"),
    parsePolicy("script-src 'self'", { disposition: 'report' }),
  ];
  const result = cspStatus({ url: 'https://cdn.test/a.js', type: 'Script' }, policies, { documentUrl: DOC });
  assert.equal(result.status, CSP_STATUS.ALLOWLISTED, 'the report-only policy does not change the enforced status');
  assert.deepEqual(result.reportOnly, { status: 'not-allowed', directive: 'script-src', matchedBy: null });

  const reportOnly = cspStatus({ url: 'https://evil.test/a.js', type: 'Script' }, [parsePolicy("script-src 'self'", { disposition: 'report' })], { documentUrl: DOC });
  assert.equal(reportOnly.status, CSP_STATUS.BROADLY_ALLOWED, 'only a report-only policy: nothing is enforced');
  assert.equal(reportOnly.reportOnly.status, CSP_STATUS.NOT_ALLOWED);
});

test('latent hosts: host sources no recorded request reached', () => {
  const policies = [
    parsePolicy("default-src 'self'; script-src 'self' https://cdn.test https://*.analytics.test 'nonce-x'; img-src * data:; connect-src https://api.test/v1/ wss://live.test; frame-ancestors https://partner.test; report-uri https://report.test/csp?key=1"),
    parsePolicy("connect-src https://beta.test", { disposition: 'report' }),
  ];
  const observed = ['https://www.example.com/', 'https://cdn.test/lib.js', { url: 'https://eu.analytics.test/collect' }, 'https://api.test/other/path'];
  const latent = latentHosts(policies, observed, { documentUrl: DOC });
  assert.deepEqual(latent, [
    { status: 'latent', source: 'https://beta.test', directives: ['connect-src'], disposition: 'report' },
    { status: 'latent', source: 'wss://live.test', directives: ['connect-src'], disposition: 'enforce' },
  ], "a reached host is not latent whatever the path; 'self', *, schemes, frame-ancestors and report-uri are never listed");
  assert.equal(latentHosts(policies, [...observed, 'wss://live.test/socket', 'https://beta.test/'], { documentUrl: DOC }).length, 0);
});

test('sanitising: no nonce or hash value and no report query string survives', () => {
  const header = "script-src 'nonce-S3cr3tN0nce==' 'sha384-OqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC' 'NONCE-UPPER' 'unsafe-INLINE'; "
    + "style-src 'sha256-K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols='; report-uri https://user:pw@csp.report.test/r/abc?api_key=TOPSECRET#frag /local?token=1; report-to grp; img-src https://img.test/a?b=c";
  const policy = parsePolicy(header);
  const stored = JSON.stringify(policy);
  for (const secret of ['S3cr3tN0nce', 'OqVuAfXRKap7', 'K7gNU3sdo', 'UPPER', 'TOPSECRET', 'api_key', 'token=1', 'frag', 'user:pw', 'b=c']) {
    assert.ok(!stored.includes(secret), `${secret} is not stored`);
  }
  assert.deepEqual(policy.directives['script-src'], ["'nonce-…'", "'sha384-…'", "'unsafe-inline'"]);
  assert.deepEqual(policy.directives['style-src'], ["'sha256-…'"]);
  assert.deepEqual(policy.directives['report-uri'], ['https://csp.report.test/r/abc', '/local']);
  assert.deepEqual(policy.directives['report-to'], ['grp']);
  assert.deepEqual(policy.directives['img-src'], ['https://img.test/a']);
  assert.deepEqual(Object.keys(policy).sort(), ['directives', 'disposition', 'source'], 'the raw header is not kept');
  // Parsing rules: first of a repeated directive counts; names are lowercased.
  assert.deepEqual(parsePolicy("SCRIPT-SRC a.test; script-src b.test").directives, { 'script-src': ['a.test'] });
  // A <meta> policy cannot report, frame-ancestor or sandbox.
  assert.deepEqual(Object.keys(parsePolicy("default-src 'self'; report-uri /r; frame-ancestors 'none'; sandbox", { source: 'meta' }).directives), ['default-src']);
  // Findings from the raw text are sanitised too.
  const findings = JSON.stringify(evaluatePolicy("script-src 'nonce-abc' 'sha256-K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols='; report-uri https://r.test/?k=SECRET"));
  assert.ok(!/nonce-abc|K7gNU3sdo|SECRET/.test(findings));
});

test('the evaluator runs locally and returns findings for an unsafe policy', () => {
  assert.equal(CSP_EVALUATOR.version, CSP_EVALUATOR_PACKAGE.version);
  const findings = evaluatePolicy(parsePolicy("script-src 'unsafe-inline' *"));
  const types = findings.map((f) => f.type);
  assert.ok(types.includes('script-unsafe-inline'), types.join(', '));
  assert.ok(types.includes('plain-wildcard'));
  assert.ok(types.includes('missing-directives'));
  const inline = findings.find((f) => f.type === 'script-unsafe-inline');
  assert.equal(inline.severity, 'high');
  assert.equal(inline.directive, 'script-src');
  assert.equal(typeof inline.description, 'string');
  assert.equal(findings[0].severity, 'high', 'most severe first');
  // A strict policy has no high finding.
  const strict = evaluatePolicy(parsePolicy("script-src 'nonce-r4nd0mR4nd0m' 'strict-dynamic'; object-src 'none'; base-uri 'none'; require-trusted-types-for 'script'"));
  assert.deepEqual(strict.filter((f) => f.severity === 'high'), []);
  assert.ok(!strict.some((f) => f.type === 'nonce-length'), 'the stand-in for a stored nonce is not judged');
  // A short nonce is judged when the raw text is evaluated at capture time.
  assert.ok(evaluatePolicy("script-src 'nonce-abc'").some((f) => f.type === 'nonce-length'));
  // Report-Only policies are evaluated the same way; the caller shows them apart.
  assert.deepEqual(evaluatePolicy(parsePolicy("script-src *", { disposition: 'report' })), evaluatePolicy(parsePolicy("script-src *")));
});

test('weak links combine Exposure with the CSP status', () => {
  assert.equal(linkKind('red', 'allowlisted'), 'accepted-weak-link');
  assert.equal(linkKind('inconsistent', 'allowlisted'), 'accepted-weak-link');
  assert.equal(linkKind('red', 'broadly-allowed'), 'unmanaged-weak-link');
  assert.equal(linkKind('inconsistent', 'broadly-allowed'), 'unmanaged-weak-link');
  assert.equal(linkKind('red', 'delegated'), null);
  assert.equal(linkKind('red', 'not-allowed'), null);
  assert.equal(linkKind('green', 'broadly-allowed'), null);
  assert.equal(linkKind('unknown', 'allowlisted'), null);
});

test('the vendored evaluator names its package and makes no network call and no string evaluation', () => {
  const source = fs.readFileSync(path.join(ROOT, 'extension', 'core', 'vendor', 'csp-evaluator.js'), 'utf8');
  assert.match(source, new RegExp(`csp_evaluator ${CSP_EVALUATOR_PACKAGE.version.replaceAll('.', '\\.')}`));
  assert.ok(source.includes(`integrity ${CSP_EVALUATOR_PACKAGE.integrity}`));
  assert.match(source, /Apache License, Version 2\.0/);
  assert.ok(!/\b(fetch|importScripts|require)\(|XMLHttpRequest|sendBeacon|new (WebSocket|EventSource|WebTransport)\b|\beval\(|new Function\(|withgoogle/.test(source.replace(/^\/\/.*$/gm, '')));
  assert.ok(fs.readFileSync(path.join(ROOT, 'extension', 'core', 'vendor', 'csp-evaluator.LICENSE.txt'), 'utf8').includes('Apache License'));
});
