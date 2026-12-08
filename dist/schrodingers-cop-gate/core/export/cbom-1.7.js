// CycloneDX 1.7 CBOM mapper (EXP-01, section 8.2).
// Field names were checked against bom-1.7.schema.json; test/unit validates every
// export against that schema.

import { CA_KEY_BASIS_TEXT, caKeyNames, caKeyRuleLabel } from '../agility.js';
import { describeCipher, describeGroup, signatureScheme } from '../data/tls-names.js';
import { isPqGroup, tlsVersionNumber } from '../classify.js';
import { RULESET } from '../data/ruleset.js';
import { fnv1a, redactUrl } from '../util.js';
import { LIMITS_STATEMENT, SENSITIVITY_NOTICE } from './csv.js';
import { priorityMappingText } from '../priority.js';
import { schemaOf } from '../recording.js';
import { loadedByIndex } from '../inventory.js';
import { describeMix } from '../state.js';
import { unprotectedRuleOf } from '../verdict.js';
import { citationText, evaluate, packCipher, withPolicyPack } from '../crypto-policy.js';

const NS = 'schrodingers-cop';

function prop(name, value) {
  return { name: `${NS}:${name}`, value: value === null || value === undefined ? '' : String(value) };
}

function isoFromEpoch(seconds) {
  return seconds ? new Date(seconds * 1000).toISOString() : undefined;
}

// The hash at the end of a TLS 1.2 suite name with a separate MAC, as Chrome names the MAC.
const MAC_SUFFIX = { 'HMAC-SHA1': 'SHA', 'HMAC-SHA256': 'SHA256', 'HMAC-SHA384': 'SHA384' };

/**
 * IANA-style cipher suite name where it can be derived from what Chrome reports. The TLS 1.3
 * suite and the TLS 1.2 hash of each AEAD cipher come from the policy pack (WP10); a CBC
 * suite takes its hash from the MAC Chrome reported (decision D10).
 */
export function cipherSuiteName(conn) {
  const cipher = String(conn.cipher ?? '').toUpperCase();
  const version = tlsVersionNumber(conn.tlsProtocol);
  if (!cipher) return 'unknown';
  const suites = packCipher(cipher)?.suites ?? {};
  if (version !== null && version >= 1.3) return suites.tls13 ?? cipher;
  const hash = suites.tls12Hash ?? MAC_SUFFIX[String(conn.mac ?? '').toUpperCase()];
  if (conn.keyExchange && hash) return `TLS_${conn.keyExchange}_WITH_${cipher}_${hash}`;
  return conn.keyExchange ? `TLS_${conn.keyExchange}_WITH_${cipher}` : cipher;
}

/** Class, status and citation of one algorithm under the profile and date of the inventory (WP10). */
function policyProps(observation, policy) {
  const r = evaluate(observation, policy?.profileId, policy?.asOfDate);
  return [prop('policy-class', r.class), prop('policy-status', r.status), ...(r.citation ? [prop('policy-citation', citationText(r.citation))] : [])];
}

function slug(text) {
  return String(text).toLowerCase().replace(/[^a-z0-9.]+/g, '-').replace(/^-+|-+$/g, '') || 'unknown';
}

function groupComponent(name, ruleSet, policy) {
  const info = describeGroup(name);
  const algorithmProperties = { primitive: info?.primitive ?? 'unknown', executionEnvironment: 'unknown' };
  if (info?.family) algorithmProperties.algorithmFamily = info.family;
  if (info?.parameterSet) algorithmProperties.parameterSetIdentifier = info.parameterSet;
  if (info?.curve) algorithmProperties.ellipticCurve = info.curve;
  algorithmProperties.cryptoFunctions = info?.primitive === 'kem' ? ['keygen', 'encapsulate', 'decapsulate'] : ['keygen'];
  if (info) {
    algorithmProperties.classicalSecurityLevel = info.classicalSecurityLevel;
    algorithmProperties.nistQuantumSecurityLevel = info.nistQuantumSecurityLevel;
  }
  return {
    type: 'cryptographic-asset',
    'bom-ref': `crypto:algorithm:key-exchange:${slug(name)}`,
    name,
    description: 'TLS key exchange group as negotiated',
    cryptoProperties: { assetType: 'algorithm', algorithmProperties },
    properties: [
      prop('role', 'key-exchange'),
      prop('pq-allowlist', isPqGroup(name, ruleSet)),
      prop('hybrid', Boolean(info?.hybrid)),
      ...policyProps({ kind: 'kex', name }, policy),
    ],
  };
}

function cipherComponent(name, policy) {
  const info = describeCipher(name);
  const algorithmProperties = { primitive: info?.primitive ?? 'unknown', executionEnvironment: 'unknown', cryptoFunctions: ['encrypt', 'decrypt'] };
  if (info?.family) algorithmProperties.algorithmFamily = info.family;
  if (info?.parameterSet) algorithmProperties.parameterSetIdentifier = info.parameterSet;
  if (info?.mode) algorithmProperties.mode = info.mode;
  if (info) {
    algorithmProperties.classicalSecurityLevel = info.classicalSecurityLevel;
    algorithmProperties.nistQuantumSecurityLevel = info.nistQuantumSecurityLevel;
  }
  return {
    type: 'cryptographic-asset',
    'bom-ref': `crypto:algorithm:cipher:${slug(name)}`,
    name,
    description: 'TLS record protection cipher as negotiated',
    cryptoProperties: { assetType: 'algorithm', algorithmProperties },
    properties: [prop('role', 'cipher'), ...policyProps({ kind: 'cipher', name }, policy)],
  };
}

function signatureComponent(code, policy) {
  const scheme = signatureScheme(code);
  const algorithmProperties = { primitive: 'signature', executionEnvironment: 'unknown', cryptoFunctions: ['sign', 'verify'] };
  if (scheme.family) algorithmProperties.algorithmFamily = scheme.family;
  if (scheme.parameterSet) algorithmProperties.parameterSetIdentifier = scheme.parameterSet;
  if (scheme.curve) algorithmProperties.ellipticCurve = scheme.curve;
  if (scheme.pq === false) algorithmProperties.nistQuantumSecurityLevel = 0;
  return {
    type: 'cryptographic-asset',
    'bom-ref': `crypto:algorithm:signature:${slug(scheme.name)}`,
    name: scheme.name,
    description: 'TLS server signature scheme as negotiated',
    cryptoProperties: { assetType: 'algorithm', algorithmProperties },
    properties: [
      prop('role', 'server-signature'),
      prop('authentication', scheme.pq === true ? 'pq' : scheme.pq === false ? 'classical' : 'unknown'),
      ...policyProps({ kind: 'signature', code }, policy),
    ],
  };
}

/**
 * @param {object} cert a leaf certificate of the recording
 * @param {object|null} agility the agility reading of an endpoint that presented it (work package 5)
 */
function certificateComponent(cert, agility = null) {
  const certificateProperties = {
    subjectName: cert.subject,
    issuerName: cert.issuer,
    certificateFormat: 'X.509',
  };
  const from = isoFromEpoch(cert.validFrom);
  const to = isoFromEpoch(cert.validTo);
  if (from) certificateProperties.notValidBefore = from;
  if (to) certificateProperties.notValidAfter = to;
  if (cert.sanList?.length) {
    const shown = cert.sanList.slice(0, 50).map((s) => `DNS:${s}`).join(', ');
    const more = cert.sanList.length > 50 ? ` (+${cert.sanList.length - 50} more)` : '';
    certificateProperties.certificateExtensions = [{ commonExtensionName: 'subjectAlternativeName', commonExtensionValue: `${shown}${more}` }];
  }
  const properties = [prop('certificate-transparency', cert.ct ?? 'unknown')];
  const leaf = cert.chain?.[0];
  if (leaf) {
    properties.push(prop('public-key-algorithm', [leaf.publicKeyAlgorithm, leaf.publicKeyCurve, leaf.publicKeyBits && `${leaf.publicKeyBits} bit`].filter(Boolean).join(' ')));
    properties.push(prop('signature-algorithm', leaf.signatureAlgorithm));
    properties.push(prop('chain-length', cert.chain.length));
  }
  // Lifetime and renewal, counted from the end of the recording. Behind interception the
  // certificate is the product's, so none of it is read.
  if (agility?.status === 'intercepted') properties.push(prop('agility', 'not valid behind interception'));
  const reading = agility?.leaves?.find((l) => l.certKey === cert.key);
  if (reading) {
    properties.push(
      prop('lifetime-days', reading.lifetimeDays),
      prop('remaining-days', reading.remainingDays),
      prop('remaining-fraction', reading.remainingFraction),
      prop('lifetime-band', reading.band),
      prop('lifetime-cap-days', reading.capDays),
    );
    if (reading.flags.length) properties.push(prop('cert-flags', reading.flags.join(' ')));
  }
  // The CA keys above this certificate that a browser rule applies to: from its own chain,
  // or by the name of its issuer when the chain was not read.
  const above = (agility?.caKey?.keys ?? []).filter((k) => (cert.chain?.length > 1 ? cert.chain.slice(1).some((link) => link.subject === k.subject) : k.subject === cert.issuer));
  if (above.length) {
    const own = { ...agility.caKey, keys: above };
    properties.push(prop('ca-key', `${caKeyNames(own)}, ${CA_KEY_BASIS_TEXT[above[0].basis]}`), prop('ca-key-rule', caKeyRuleLabel({ rule: above[0].rule })));
  }
  const longest = agility?.chain?.longestLivedChainKey;
  if (longest && cert.chain?.length) properties.push(prop('longest-lived-chain-key', `${longest.subject} (${longest.publicKeyAlgorithm}${longest.publicKeyBits ? ` ${longest.publicKeyBits} bit` : ''}) until ${isoFromEpoch(longest.notAfter)}`));
  return {
    type: 'cryptographic-asset',
    'bom-ref': `crypto:certificate:${cert.key}`,
    name: cert.subject || 'certificate',
    description: 'Leaf certificate as presented in the handshake',
    cryptoProperties: { assetType: 'certificate', certificateProperties },
    properties,
  };
}

function exportUrl(resourceUrl, fullUrls) {
  return fullUrls ? resourceUrl : redactUrl(resourceUrl);
}

/**
 * @param {{meta: object, inventory: object, resources: object[]}} recording
 * @param {{fullUrls?: boolean, serialNumber: string, timestamp: string, ruleSet?: object}} options
 */
export function toCycloneDx17(recording, options) {
  // A stored recording is exported with the pack excerpt it is read with, so the CBOM
  // says what the view says (WP10).
  return withPolicyPack(recording.policyPack ?? null, () => cycloneDx17(recording, options));
}

function cycloneDx17(recording, options) {
  const { meta, inventory } = recording;
  const policy = inventory.cryptoPolicy ?? null;
  const ruleSet = options.ruleSet ?? meta.ruleSet ?? RULESET;
  const targetRef = `target:${meta.targetDomain}`;

  const algorithms = new Map();
  const protocols = new Map();
  const certificates = new Map();
  const dependencies = new Map();
  const dependOn = (ref, target) => {
    if (!dependencies.has(ref)) dependencies.set(ref, new Set());
    if (target) dependencies.get(ref).add(target);
  };
  const loadedBy = loadedByIndex(recording.resources ?? [], { resourceInfo: inventory.resourceInfo ?? {}, limit: 1 });
  const rankOf = { red: 0, unknown: 1, green: 2 };

  const services = inventory.endpoints.map((ep) => {
    const ref = `endpoint:${ep.key}`;
    dependOn(targetRef, ref);
    dependOn(ref, null);

    for (const conn of ep.connections) {
      if (!conn.tlsProtocol) continue;
      const refs = [];
      if (conn.group) {
        const c = groupComponent(conn.group, ruleSet, policy);
        algorithms.set(c['bom-ref'], c);
        refs.push(c['bom-ref']);
      }
      if (conn.cipher) {
        const c = cipherComponent(conn.cipher, policy);
        algorithms.set(c['bom-ref'], c);
        refs.push(c['bom-ref']);
      }
      if (conn.sigScheme !== null && conn.sigScheme !== undefined) {
        const c = signatureComponent(conn.sigScheme, policy);
        algorithms.set(c['bom-ref'], c);
        refs.push(c['bom-ref']);
      }
      const version = tlsVersionNumber(conn.tlsProtocol);
      const isQuic = /^QUIC/i.test(conn.tlsProtocol);
      const suite = cipherSuiteName(conn);
      const protoRef = `crypto:protocol:${slug(conn.tlsProtocol)}:${slug(suite)}:${slug(conn.group || 'no-group')}:${slug(conn.sigSchemeName || 'no-signature')}`;
      let proto = protocols.get(protoRef);
      if (!proto) {
        const cipherSuite = { name: suite, algorithms: refs };
        if (conn.group) cipherSuite.tlsGroups = [conn.group];
        if (conn.sigSchemeName) cipherSuite.tlsSignatureSchemes = [conn.sigSchemeName];
        proto = {
          type: 'cryptographic-asset',
          'bom-ref': protoRef,
          name: conn.tlsProtocol,
          description: 'TLS configuration as negotiated by the recording browser',
          cryptoProperties: {
            assetType: 'protocol',
            protocolProperties: {
              type: isQuic ? 'quic' : 'tls',
              version: isQuic ? '1 (TLS 1.3 handshake)' : (version !== null ? String(version) : conn.tlsProtocol),
              cipherSuites: [cipherSuite],
            },
          },
          evidence: { occurrences: [] },
          properties: [prop('verdict', conn.verdict), prop('rule-id', conn.ruleId ?? ''), ...(conn.intercepted ? [prop('intercepted', true)] : [])],
          rank: rankOf[conn.verdict] ?? 1,
        };
        protocols.set(protoRef, proto);
      }
      proto.rank = Math.min(proto.rank, rankOf[conn.verdict] ?? 1);
      proto.evidence.occurrences.push({
        location: `${ep.scheme}://${ep.host}:${ep.port}`,
        additionalContext: [
          `verdict ${conn.verdict}`,
          `rule ${conn.ruleId ?? 'none'}`,
          conn.intercepted ? 'negotiated with an interception product, not with the endpoint' : null,
          `first observed ${new Date(Date.parse(meta.startedAt) + (conn.firstSeen ?? 0)).toISOString()}`,
          conn.remoteIp ? `remote IP ${conn.remoteIp}` : null,
          conn.httpProtocol ? `HTTP protocol ${conn.httpProtocol}` : null,
          `${conn.count} request(s)`,
          conn.ech ? 'Encrypted Client Hello used' : null,
        ].filter(Boolean).join('; '),
      });
      dependOn(ref, protoRef);
      for (const r of refs) dependOn(protoRef, r);
      if (conn.certKey && inventory.certs[conn.certKey]) {
        const cert = certificateComponent(inventory.certs[conn.certKey], ep.agility);
        certificates.set(cert['bom-ref'], cert);
        dependOn(ref, cert['bom-ref']);
      }
    }

    const service = {
      'bom-ref': ref,
      name: `${ep.host}:${ep.port}`,
      endpoints: [`${ep.scheme}://${ep.host}${ep.port ? `:${ep.port}` : ''}/`],
      properties: [
        prop('verdict', ep.verdict),
        prop('state', ep.state ?? ''),
        prop('rule-ids', ep.ruleIds.join(' ')),
        prop('party', ep.party),
        prop('category', ep.category),
        prop('category-source', ep.categorySource),
        prop('flags', ep.flags.join(' ')),
        prop('data-carrying', ep.dataCarrying),
        prop('cookies-sent', ep.sens.cookies),
        prop('authorization-sent', ep.sens.auth),
        prop('request-body-sent', ep.sens.body),
        prop('authentication', ep.authReading),
        prop('request-count', ep.requestCount),
        prop('chain-depth-max', ep.maxDepth),
        prop('tls-terminator', ep.tlsTerminator?.organisation ?? ''),
        prop('remote-ips', [...new Set(ep.connections.map((c) => c.remoteIp).filter(Boolean))].join(' ')),
        prop('first-observed', new Date(Date.parse(meta.startedAt) + (ep.firstSeen ?? 0)).toISOString()),
        prop('no-evidence-reasons', Object.entries(ep.evidenceReasons ?? {}).map(([code, n]) => `${code}:${n}`).sort().join(' ')),
      ],
    };
    if (ep.organisation && ep.organisationSource !== 'none') service.provider = { name: ep.organisation };
    if (ep.product) service.description = ep.product;
    if (ep.contact) service.properties.push(prop('contact', ep.contact));
    if (ep.state === 'inconsistent') service.properties.push(prop('key-exchange-mix', describeMix(ep.mix)));
    if (ep.interception) service.properties.push(prop('intercepted-by', `${ep.interception.product} (issuer ${ep.interception.issuer})`));
    // Roles, data tier and Subresource Integrity, when the recording captured them.
    if (ep.pageRoles) service.properties.push(prop('page-roles', ep.pageRoles.join(' ')), prop('data-tier', ep.dataTier ?? ''));
    if (ep.sri) service.properties.push(prop('sri', ep.sri.status));
    // Work package 3: the rule that makes a red endpoint weak, its findings, and the
    // hosts most of its requests were loaded through.
    if (ep.weakRule) service.properties.push(prop('weak-rule', ep.weakRule));
    if (ep.findings?.length) service.properties.push(prop('findings', ep.findings.join(' ')));
    // The rule that makes a red endpoint unprotected today (no encryption, or a certificate
    // problem). Only on such an endpoint: it says why within red and is no state of its own.
    const unprotected = unprotectedRuleOf(ep);
    if (unprotected) service.properties.push(prop('unprotected-now', unprotected));
    const path = loadedBy.get(ep.key)?.paths[0]?.hosts;
    if (path?.length) service.properties.push(prop('loaded-by', path.join(' > ')));
    // Work package 4: the priority of its most pressing finding.
    if (ep.priority) service.properties.push(prop('priority', ep.priority));
    // Work package 5: the class of its handshake signatures and the flags of its certificate.
    if (ep.agility?.signatureClass) service.properties.push(prop('signature-class', ep.agility.signatureClass));
    if (ep.owner) service.properties.push(prop('owner-type', ep.owner.type));
    if (ep.fixes?.length) service.properties.push(prop('fix-options', ep.fixes.join(' ')));
    if (ep.csp?.status) service.properties.push(prop('csp-status', ep.csp.status));
    if (ep.csp?.link) service.properties.push(prop('csp-link', ep.csp.link));
    if (ep.agility?.status === 'intercepted') service.properties.push(prop('agility', 'not valid behind interception'));
    if (ep.certFlags?.length) service.properties.push(prop('cert-flags', ep.certFlags.join(' ')));
    // The CA keys above its certificate, read against the dated rules of browser vendors.
    const caKey = ep.agility?.caKey;
    if (caKey) {
      service.properties.push(prop('ca-key-status', caKey.status));
      if (caKey.keys.length) service.properties.push(prop('ca-key', `${caKeyNames(caKey)}, ${CA_KEY_BASIS_TEXT[caKey.basis]}`));
      if (caKey.rule) service.properties.push(prop('ca-key-rule', caKeyRuleLabel(caKey)));
    }
    // WP10: the worst status of its key exchange and server signature under the profile.
    if (ep.policy?.kex) service.properties.push(prop('policy-kex-status', ep.policy.kex));
    if (ep.policy?.signature) service.properties.push(prop('policy-signature-status', ep.policy.signature));
    return service;
  });

  const protocolList = [...protocols.values()].sort((a, b) => a.rank - b.rank || (a['bom-ref'] < b['bom-ref'] ? -1 : 1)).map(({ rank, ...rest }) => rest);
  const sortByRef = (a, b) => (a['bom-ref'] < b['bom-ref'] ? -1 : a['bom-ref'] > b['bom-ref'] ? 1 : 0);
  const components = [...protocolList, ...[...algorithms.values()].sort(sortByRef), ...[...certificates.values()].sort(sortByRef)];

  const v = meta.versions ?? {};
  const counts = inventory.counts;
  const preflight = meta.preflight;
  const bom = {
    $schema: 'http://cyclonedx.org/schema/bom-1.7.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    serialNumber: options.serialNumber,
    version: 1,
    metadata: {
      timestamp: options.timestamp,
      lifecycles: [{ phase: 'discovery' }],
      tools: {
        components: [{
          type: 'application',
          'bom-ref': 'tool:schrodingers-cop',
          name: /gate/i.test(meta.producer ?? '') ? 'Schrödinger’s Cop gate runner' : 'Schrödinger’s Cop',
          version: String(v.extension || v.core || 'unknown'),
          description: 'Records the post-quantum readiness of one domain as observed by a browser.',
        }],
      },
      component: {
        type: 'application',
        'bom-ref': targetRef,
        name: meta.targetDomain,
        description: 'Target domain as observed in one browser recording',
        properties: [
          prop('recording-id', meta.id),
          prop('recording-name', meta.name ?? ''),
          prop('started-at', meta.startedAt),
          prop('stopped-at', meta.stoppedAt ?? ''),
          prop('stop-reason', meta.stopReason ?? ''),
          prop('recording-verdict', inventory.verdict),
          prop('endpoints-red', counts.endpoints.red),
          prop('endpoints-unknown', counts.endpoints.unknown),
          prop('endpoints-green', counts.endpoints.green),
          prop('endpoints-red-data-carrying', counts.dataCarryingRed),
          prop('endpoints-red-unprotected-now', counts.unprotectedNow?.total ?? 0),
          prop('endpoint-states', Object.entries(counts.states ?? {}).filter(([k]) => k !== 'total').map(([k, n]) => `${k}:${n}`).join(' ')),
          prop('request-states', Object.entries(counts.requests ?? {}).filter(([k]) => k !== 'total').map(([k, n]) => `${k}:${n}`).join(' ')),
          prop('evidence-quality', inventory.evidenceQuality ?? ''),
          ...pageVerdictProperties(inventory),
          ...priorityProperties(inventory),
          // Where the readings were taken (work package 8): the gate runner sets ci-runner.
          ...(meta.vantage ? [prop('vantage', meta.vantage)] : []),
          prop('requests', counts.resources.total),
          prop('source-recording', meta.sourceRecordingId ?? ''),
        ],
      },
      properties: [
        prop('limits', LIMITS_STATEMENT),
        prop('notice', SENSITIVITY_NOTICE),
        prop('schema', schemaOf(meta)),
        prop('chrome-version', v.chrome ?? ''),
        prop('extension-version', v.extension ?? ''),
        prop('core-version', v.core ?? ''),
        prop('ruleset-version', v.ruleSet ?? ruleSet.version),
        prop('pq-allowlist-version', v.pqAllowlist ?? ruleSet.pqAllowlist?.version ?? ''),
        prop('pq-allowlist', (ruleSet.pqAllowlist?.groups ?? []).map((g) => g.name).join(' ')),
        prop('catalogue-version', v.catalogue ?? ''),
        // WP10: the policy pack, profile and projection date behind every policy-status property.
        ...(policy ? [
          prop('policy-pack', policy.packVersion),
          prop('policy-profile', policy.profileId ?? ''),
          prop('policy-as-of', policy.asOfDate),
          prop('policy-evaluated-at', meta.cryptoPolicy?.evaluatedAt ?? ''),
        ] : []),
        prop('preflight-status', preflight?.status ?? 'not-run'),
        prop('preflight-endpoint', preflight?.endpoint ?? ''),
        prop('preflight-group', preflight?.group ?? ''),
        prop('urls', options.fullUrls ? 'full' : 'query strings and fragments removed'),
        ...inventory.warnings.filter((w) => w.scope !== 'browser').map((w) => prop(`warning:${w.code}`, w.message)),
      ],
    },
    services,
    components,
    dependencies: [...dependencies.entries()].map(([ref, set]) => (set.size ? { ref, dependsOn: [...set].sort() } : { ref })),
  };
  // The dependency graph may only name refs that exist in this BOM.
  const known = new Set([targetRef, ...services.map((s) => s['bom-ref']), ...components.map((c) => c['bom-ref'])]);
  bom.dependencies = bom.dependencies.filter((d) => known.has(d.ref)).map((d) => (d.dependsOn ? { ref: d.ref, dependsOn: d.dependsOn.filter((x) => known.has(x)) } : d));
  return bom;
}

/** The page verdict and the findings of a recording, or “not recorded” (work package 3). */
function pageVerdictProperties(inventory) {
  const pv = inventory.pageVerdict;
  if (!pv) return [prop('page-verdict', 'not recorded')];
  return [
    prop('page-verdict', pv.verdict),
    prop('page-verdict-headline', `${pv.title}. ${pv.text}`),
    prop('weakest-link', pv.weakest ? `${pv.weakest.host} (${pv.weakest.role}, ${pv.weakest.rule})` : ''),
    prop('findings', Object.entries(inventory.counts.findings ?? {}).map(([id, n]) => `${id}:${n}`).join(' ')),
  ];
}

/** Shelf life, the mapping used and the count per priority (work package 4). */
function priorityProperties(inventory) {
  const p = inventory.priority;
  if (!p) return [];
  return [
    prop('shelf-life', p.shelfLife),
    prop('priority-mapping', priorityMappingText(p.mapping)),
    prop('priorities', p.counts ? Object.entries(p.counts).map(([id, n]) => `${id}:${n}`).join(' ') : 'not recorded'),
  ];
}

/** Deterministic serial number for a recording, so re-exporting gives the same BOM identity. */
export function serialNumberFor(recordingId) {
  const h = (salt) => fnv1a(`${salt}:${recordingId}`);
  const hex = `${h('a')}${h('b')}${h('c')}${h('d')}`;
  const variant = ((parseInt(hex[16], 16) & 0x3) | 0x8).toString(16);
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-${variant}${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

export { exportUrl };
