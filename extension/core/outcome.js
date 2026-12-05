// Outcome of a recording, for the summary the panel shows first (summary-first redesign).
// Read from the endpoint states only: certificates, CSP, SRI and the policy pack never
// change it, as they never change a colour.

export const RECORDING_OUTCOME = Object.freeze({ FAILED: 'failed', PASSED: 'passed', INCONCLUSIVE: 'inconclusive' });

export const RECORDING_OUTCOME_LABEL = Object.freeze({ failed: 'Failed', passed: 'Passed', inconclusive: 'Inconclusive' });

export const RECORDING_OUTCOME_TEXT = Object.freeze({
  failed: 'At least one endpoint is red: it was reached without post-quantum key exchange, or only some of its connections used it.',
  passed: 'Every endpoint that could be judged used post-quantum key exchange.',
  inconclusive: 'Nothing is red, but some endpoints could not be judged.',
  empty: 'No endpoint was reached during the recording.',
});

/**
 * @param {Record<string, number>|null|undefined} states endpoint counts per state, as summary.counts.states
 * @returns {{outcome: string, red: number, green: number, unjudged: number, total: number, empty: boolean}}
 *   red counts Red and Inconsistent endpoints; unjudged counts Intercepted, Not observed and Unknown.
 */
export function outcomeOf(states) {
  const n = (k) => Number(states?.[k] ?? 0);
  const red = n('red') + n('inconsistent');
  const green = n('green');
  const unjudged = n('intercepted') + n('not-observed') + n('unknown');
  const total = n('total') || red + green + unjudged;
  const outcome = red > 0 ? RECORDING_OUTCOME.FAILED : unjudged > 0 || green === 0 ? RECORDING_OUTCOME.INCONCLUSIVE : RECORDING_OUTCOME.PASSED;
  return { outcome, red, green, unjudged, total, empty: total === 0 };
}
