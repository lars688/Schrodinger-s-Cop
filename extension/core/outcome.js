// Outcome of a recording, for the summary the panel shows first (summary-first redesign).
// Read from the endpoint states only: certificates, CSP, SRI and the policy pack never
// change it, as they never change a colour. The list of trusted interception products
// decides which endpoints are Intercepted, and so whether a recording needs investigation.

export const RECORDING_OUTCOME = Object.freeze({ FAILED: 'failed', INVESTIGATE: 'investigate', PASSED: 'passed', INCONCLUSIVE: 'inconclusive' });

export const RECORDING_OUTCOME_LABEL = Object.freeze({ failed: 'Failed', investigate: 'Needs investigation', passed: 'Passed', inconclusive: 'Inconclusive' });

export const RECORDING_OUTCOME_TEXT = Object.freeze({
  failed: 'At least one endpoint is red: it was reached without post-quantum key exchange, or only some of its connections used it.',
  investigate: 'Nothing is red, but a product that is not on your trusted list terminated TLS for some endpoints, so what was seen describes that product. Find out what it is before reading the result.',
  passed: 'Every endpoint that could be judged used post-quantum key exchange.',
  inconclusive: 'Nothing is red, but some endpoints could not be judged.',
  empty: 'No endpoint was reached during the recording.',
});

/**
 * The first line that applies decides: Failed on any Red or Inconsistent endpoint; Needs
 * investigation on any Intercepted (yellow) endpoint; Inconclusive when some endpoints were
 * not judged or none is green; Passed otherwise.
 *
 * @param {Record<string, number>|null|undefined} states endpoint counts per state, as summary.counts.states
 * @returns {{outcome: string, red: number, intercepted: number, green: number, unjudged: number, total: number, empty: boolean}}
 *   red counts Red and Inconsistent endpoints; intercepted the yellow ones; unjudged counts
 *   Not observed and Unknown.
 */
export function outcomeOf(states) {
  const n = (k) => Number(states?.[k] ?? 0);
  const red = n('red') + n('inconsistent');
  const intercepted = n('intercepted');
  const green = n('green');
  const unjudged = n('not-observed') + n('unknown');
  const total = n('total') || red + intercepted + green + unjudged;
  let outcome;
  if (red > 0) outcome = RECORDING_OUTCOME.FAILED;
  else if (intercepted > 0) outcome = RECORDING_OUTCOME.INVESTIGATE;
  else if (unjudged > 0 || green === 0) outcome = RECORDING_OUTCOME.INCONCLUSIVE;
  else outcome = RECORDING_OUTCOME.PASSED;
  return { outcome, red, intercepted, green, unjudged, total, empty: total === 0 };
}
