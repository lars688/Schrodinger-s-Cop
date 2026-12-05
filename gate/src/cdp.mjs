// A small DevTools Protocol client for the gate runner.
//
// Playwright drives the page over its own connection. This second connection only
// observes: it attaches to the page target with a flat session, the same shape the
// extension gets from chrome.debugger, so the shared capture controller runs on it
// unchanged. Every command goes through the "gate" guard of the core (SEC-03).

import fs from 'node:fs';
import path from 'node:path';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
// Set SCC_GATE_TRACE=1 to print the protocol traffic of the observing connection: method
// names and addresses without query string or fragment, no payloads, no page titles.
const TRACE = process.env.SCC_GATE_TRACE === '1';

function traceAddress(address) {
  try {
    const u = new URL(address);
    return /^(https?|wss?):$/.test(u.protocol) ? `${u.origin}${u.pathname}` : u.protocol;
  } catch { return ''; }
}

/** What a trace line may show of a message: addresses cut down, everything else left out. */
export function traceDetail(params) {
  const address = params?.targetInfo?.url ?? params?.request?.url ?? params?.response?.url ?? params?.url;
  const kind = params?.targetInfo?.type ?? params?.type ?? '';
  const text = [typeof kind === 'string' ? kind : '', typeof address === 'string' ? traceAddress(address) : ''].filter(Boolean).join(' ');
  return text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ').slice(0, 160);
}

/** Read the browser's DevTools address from its profile folder. */
export async function browserEndpoint(userDataDir, timeoutMs = 15_000) {
  const file = path.join(userDataDir, 'DevToolsActivePort');
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      const [port, wsPath] = fs.readFileSync(file, 'utf8').trim().split(/\r?\n/);
      if (/^\d+$/.test(port) && wsPath) return `ws://127.0.0.1:${port}${wsPath}`;
    } catch { /* not written yet */ }
    if (Date.now() > deadline) throw new Error('The browser did not publish its DevTools address.');
    await sleep(50);
  }
}

export class CdpConnection {
  constructor(socket) {
    this.socket = socket;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Set();
    this.closed = false;
    socket.addEventListener('message', (event) => this.onMessage(event.data));
    socket.addEventListener('close', () => this.onClose());
    socket.addEventListener('error', () => this.onClose());
  }

  static connect(url, timeoutMs = 10_000) {
    return new Promise((resolve, reject) => {
      // Loopback only: the address comes from the browser this runner started.
      if (!/^ws:\/\/127\.0\.0\.1:\d+\//.test(url)) { reject(new Error('The DevTools address is not on the loopback interface.')); return; }
      const socket = new WebSocket(url);
      const timer = setTimeout(() => { try { socket.close(); } catch { /* ignore */ } reject(new Error('Timed out connecting to the browser.')); }, timeoutMs);
      socket.addEventListener('open', () => { clearTimeout(timer); resolve(new CdpConnection(socket)); }, { once: true });
      socket.addEventListener('error', () => { clearTimeout(timer); reject(new Error('Could not connect to the browser’s DevTools address.')); }, { once: true });
    });
  }

  onMessage(data) {
    let message;
    try { message = JSON.parse(typeof data === 'string' ? data : Buffer.from(data).toString('utf8')); } catch { return; }
    if (message.id !== undefined) {
      const entry = this.pending.get(message.id);
      if (!entry) return;
      this.pending.delete(message.id);
      if (message.error) entry.reject(new Error(`${entry.method}: ${message.error.message}`));
      else entry.resolve(message.result ?? {});
      return;
    }
    if (typeof message.method !== 'string') return;
    if (TRACE && !/^Network\.(dataReceived|resourceChangedPriority)/.test(message.method)) process.stderr.write(`[cdp] < ${message.method} ${(message.sessionId ?? '').slice(0, 6)} ${traceDetail(message.params)}\n`);
    for (const listener of this.listeners) {
      try { listener(message.sessionId ?? '', message.method, message.params ?? {}); } catch { /* a listener must not break the connection */ }
    }
  }

  onClose() {
    if (this.closed) return;
    this.closed = true;
    for (const entry of this.pending.values()) entry.reject(new Error(`${entry.method}: the connection closed`));
    this.pending.clear();
  }

  /** Subscribe to events: (sessionId, method, params). */
  onEvent(listener) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  send(method, params = {}, sessionId = '') {
    if (this.closed) return Promise.reject(new Error(`${method}: the connection is closed`));
    const id = this.nextId++;
    const message = { id, method, params };
    if (sessionId) message.sessionId = sessionId;
    if (TRACE) process.stderr.write(`[cdp] > ${method} ${sessionId.slice(0, 6)} ${traceDetail(params)}\n`);
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, method });
      try { this.socket.send(JSON.stringify(message)); } catch (error) { this.pending.delete(id); reject(error); }
    });
  }

  close() {
    try { this.socket.close(); } catch { /* already closed */ }
    this.onClose();
  }
}
