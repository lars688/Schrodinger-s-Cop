// Classification rule set (specification section 7).
//
// This file is DATA. The engine in ../classify.js interprets it and has no rule
// of its own. Change a rule here, bump `version`, and every recording made afterwards
// stores the new version next to its verdicts (CLS-03).
//
// Since WP10 the crypto facts the rules test come from the reviewed policy pack
// (policy/policy-pack.json, read through ../crypto-policy.js): the PQ allowlist is every
// group the pack lets count as PQ key exchange, and the TLS version below which no PQ key
// exchange is possible is the pack's. The allowlist keeps its shape, so a rule set file
// or a gate bundle written before the pack still reads the same way.
//
// Condition vocabulary understood by the engine:
//   scheme: [..]               URL scheme is one of the list
//   evidence: 'none'           no TLS evidence was observed for the request
//   certificateError: true     the request failed with a certificate error
//   securityStateNot: 'secure' a response arrived and its security state differs
//   tlsBelow: '1.3'            negotiated protocol version is lower
//   tlsAtLeast: '1.3'          negotiated protocol is this version or newer; QUIC counts as TLS 1.3
//   groupOnAllowlist: bool     key exchange group is, or is not, on the PQ allowlist
//   groupClass: 'unknown'      the policy pack has not classified the key exchange group
//   authentication: 'classical'
//   any: [cond, ..] / all: [cond, ..]
// Rules run top to bottom and the first match decides.

import { derivedAllowlist, pqKexMinimumVersion } from '../crypto-policy.js';

const PQ_TLS = pqKexMinimumVersion();

export const RULESET = Object.freeze({
  format: 'schrodingers-cop-ruleset',
  formatVersion: 1,
  id: 'default',
  version: '1.1.0',
  published: '2026-12-05',
  title: 'Schrödinger’s Cop rule set 1',

  // Derived from the policy pack: X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024
  // (RFC 10024) in pack 2026.12.0.
  pqAllowlist: derivedAllowlist(),

  policy: {
    // Classical authentication raises a flag only. Set to true once PQ certificates
    // are publicly trusted; rule R-AUTH-CLASSICAL then turns such connections red.
    classicalAuthenticationIsRed: false,
  },

  rules: [
    {
      order: 1,
      id: 'R-NA',
      verdict: 'excluded',
      summary: 'Not a network request',
      description: 'The scheme is data, blob, about or an extension or browser-internal scheme. No connection was made.',
      when: { scheme: ['data', 'blob', 'about', 'javascript', 'file', 'filesystem', 'chrome', 'chrome-extension', 'chrome-untrusted', 'chrome-search', 'devtools', 'moz-extension', 'extension', 'edge', 'view-source'] },
    },
    {
      order: 2,
      id: 'R-CLEARTEXT',
      verdict: 'red',
      summary: 'Cleartext',
      description: 'The scheme is http or ws. Nothing protects the traffic.',
      when: { scheme: ['http', 'ws'] },
    },
    {
      order: 3,
      id: 'R-NOEVIDENCE',
      verdict: 'unknown',
      summary: 'No TLS evidence',
      description: 'No handshake result was observed: the response came from a cache or a service worker, or the request failed, was blocked or was cancelled.',
      when: { evidence: 'none' },
    },
    {
      order: 4,
      id: 'R-CERT',
      verdict: 'red',
      summary: 'Certificate problem',
      description: 'The certificate was rejected, or the security state of the response is other than secure.',
      when: { any: [{ certificateError: true }, { securityStateNot: 'secure' }] },
    },
    {
      order: 5,
      id: 'R-TLS-OLD',
      verdict: 'red',
      summary: 'TLS below 1.3',
      description: 'The negotiated protocol is older than TLS 1.3, which has no PQ key exchange.',
      when: { tlsBelow: PQ_TLS },
    },
    {
      order: 5.5,
      id: 'R-AUTH-CLASSICAL',
      verdict: 'red',
      summary: 'Classical authentication',
      description: 'The server authenticated with a quantum-vulnerable signature. Active only when the policy switch classicalAuthenticationIsRed is on.',
      enabledByPolicy: 'classicalAuthenticationIsRed',
      when: { all: [{ tlsAtLeast: PQ_TLS }, { authentication: 'classical' }] },
    },
    {
      order: 5.8,
      id: 'R-POLICY-UNKNOWN',
      verdict: 'unknown',
      summary: 'Key exchange group not classified',
      description: 'TLS 1.3 or QUIC was negotiated with a key exchange group that the policy pack does not classify yet, so it is neither green nor red until the pack is reviewed.',
      when: { all: [{ tlsAtLeast: PQ_TLS }, { groupOnAllowlist: false }, { groupClass: 'unknown' }] },
    },
    {
      order: 6,
      id: 'R-KEX-CLASSICAL',
      verdict: 'red',
      summary: 'Classical key exchange',
      description: 'TLS 1.3 or QUIC was negotiated with a key exchange group outside the PQ allowlist.',
      when: { all: [{ tlsAtLeast: PQ_TLS }, { groupOnAllowlist: false }] },
    },
    {
      order: 7,
      id: 'R-PQ-KEX',
      verdict: 'green',
      summary: 'PQ key exchange observed',
      description: 'TLS 1.3 or QUIC was negotiated with a key exchange group on the PQ allowlist.',
      when: { all: [{ tlsAtLeast: PQ_TLS }, { groupOnAllowlist: true }] },
    },
  ],

  // Used when no rule matches, for example when Chrome reports TLS 1.3 without naming the group.
  fallback: {
    id: 'R-NOEVIDENCE',
    verdict: 'unknown',
    summary: 'No TLS evidence',
    description: 'The handshake result is incomplete, so the connection stays unobserved.',
  },

  limits: 'A reading is what one client negotiated on one network path at one moment. Green shows that the endpoint supports PQ key exchange. Red shows that this path did not get it; the cause can be the server, a TLS-inspecting proxy or a browser policy.',
});
