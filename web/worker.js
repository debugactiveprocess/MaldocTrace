// The analysis runs here, off the page's main thread, so the page stays
// responsive and a long or stuck analysis can be stopped by terminating
// the worker. The engine is MaldocTrace compiled to WebAssembly.
'use strict';

importScripts('wasm_exec.js');

let api = null;

// After the engine is loaded the worker needs no network at all: the
// request APIs are removed from its scope, so nothing a sample makes the
// engine do could reach a server even through a bug. (GitHub Pages cannot
// send a Content-Security-Policy header for the worker; this is the
// worker's equivalent of the page's connect-src 'none'.)
function lockNetwork() {
  const blocked = () => { throw new Error('network access is disabled'); };
  for (const name of ['fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource', 'WebTransport']) {
    try { Object.defineProperty(self, name, { value: blocked, writable: false, configurable: false }); } catch (e) { /* not present */ }
  }
  try { Object.defineProperty(self, 'importScripts', { value: blocked, writable: false, configurable: false }); } catch (e) { /* ignore */ }
  if (self.navigator && 'sendBeacon' in self.navigator) {
    try { Object.defineProperty(self.navigator, 'sendBeacon', { value: blocked }); } catch (e) { /* ignore */ }
  }
}

async function load() {
  const go = new self.Go();
  const response = await fetch('maldoctrace.wasm');
  if (!response.ok) throw new Error('cannot load maldoctrace.wasm (' + response.status + ')');
  let result;
  if (WebAssembly.instantiateStreaming && (response.headers.get('content-type') || '').includes('wasm')) {
    result = await WebAssembly.instantiateStreaming(response, go.importObject);
  } else {
    result = await WebAssembly.instantiate(await response.arrayBuffer(), go.importObject);
  }
  go.run(result.instance);
  api = self.maldoctrace;
  lockNetwork();
  return api.version();
}

const ready = load();

self.onmessage = async (ev) => {
  const msg = ev.data;
  try {
    if (msg.type === 'init') {
      const v = await ready;
      self.postMessage({ type: 'ready', version: v.version, commit: v.commit });
      return;
    }
    await ready;
    if (msg.type === 'analyze') {
      const out = await api.analyze(new Uint8Array(msg.bytes), msg.name, JSON.stringify(msg.options || {}));
      self.postMessage({ type: 'result', seq: msg.seq, id: out.id, result: out.result });
    } else if (msg.type === 'zip') {
      const z = await api.zip(msg.id);
      self.postMessage({ type: 'zip', seq: msg.seq, bytes: z.buffer }, [z.buffer]);
    } else if (msg.type === 'release') {
      api.release(msg.id);
    }
  } catch (e) {
    self.postMessage({ type: 'error', seq: msg.seq, message: (e && e.message) || String(e) });
  }
};
