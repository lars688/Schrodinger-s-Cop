// The panel's only channel: messages to the extension's own background worker.
// The panel makes no network request (the page CSP has connect-src 'none').

export class ApiError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'ApiError';
    this.code = code ?? null;
  }
}

export async function call(type, payload = {}) {
  let response;
  try {
    response = await chrome.runtime.sendMessage({ type, payload });
  } catch (error) {
    throw new ApiError(`The background worker did not answer: ${error?.message ?? error}`, 'no-worker');
  }
  if (!response) throw new ApiError('The background worker did not answer.', 'no-worker');
  if (!response.ok) throw new ApiError(response.error?.message ?? 'The request failed.', response.error?.code);
  return response.result;
}

/** Pushes from the worker: state, live, stopped, history, labels, replay. Reconnects when the worker restarts. */
export function subscribe(onMessage) {
  let closed = false;
  let port = null;
  const open = () => {
    if (closed) return;
    try {
      port = chrome.runtime.connect({ name: 'panel' });
    } catch {
      setTimeout(open, 1000);
      return;
    }
    port.onMessage.addListener((message) => { try { onMessage(message); } catch (error) { console.error(error); } });
    port.onDisconnect.addListener(() => { port = null; setTimeout(open, 500); });
  };
  open();
  return () => { closed = true; try { port?.disconnect(); } catch { /* already gone */ } };
}

/** Hand a text file to the browser's download manager (EXP: files leave only on export). */
export async function saveFile({ name, text, mime }) {
  const url = URL.createObjectURL(new Blob([text], { type: `${mime || 'text/plain'};charset=utf-8` }));
  try {
    return await chrome.downloads.download({ url, filename: name, saveAs: false, conflictAction: 'uniquify' });
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }
}

/** The tab to record when the panel runs in a tab of its own (used by tests and pop-outs). */
export function forcedTabId() {
  const value = Number(new URLSearchParams(location.search).get('tab'));
  return Number.isInteger(value) && value > 0 ? value : undefined;
}
