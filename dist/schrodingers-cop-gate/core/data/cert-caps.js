// Maximum lifetime of a publicly trusted TLS certificate, as the CA/Browser Forum
// Baseline Requirements set it (ballot SC-081). One table, so that a change of the
// schedule is one edit. Dates are the issue dates from which the cap applies, UTC.
// Improvement brief, work package 5: “398 days before 15 March 2026, 200 from 15 March
// 2026, 100 from 15 March 2027, 47 from 15 March 2029.”

export const CERT_CAPS_VERSION = '2025-04-sc081';

export const CERT_CAPS = Object.freeze([
  Object.freeze({ from: null, maxDays: 398 }),
  Object.freeze({ from: '2026-03-15', maxDays: 200 }),
  Object.freeze({ from: '2027-03-15', maxDays: 100 }),
  Object.freeze({ from: '2029-03-15', maxDays: 47 }),
]);

const fromMs = (cap) => (cap.from ? Date.parse(`${cap.from}T00:00:00Z`) : -Infinity);

/** The cap that applied to a certificate issued at `issuedAtMs`. */
export function capAt(issuedAtMs) {
  let current = CERT_CAPS[0];
  for (const cap of CERT_CAPS) if (issuedAtMs >= fromMs(cap)) current = cap;
  return current;
}

/** The next cap after `atMs`, or null when the table has none. */
export function nextCapAfter(atMs) {
  return CERT_CAPS.find((cap) => fromMs(cap) > atMs) ?? null;
}
