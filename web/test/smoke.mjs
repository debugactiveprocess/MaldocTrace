// Browser smoke test of the web version: serves web/ locally, loads the
// page in headless Chromium, analyses a few synthetic inputs and checks
// the verdicts, the recovered-files ZIP and that no request leaves the
// page's origin (and that none at all is made during the analysis).
//
//   npm install --no-save playwright && npx playwright install chromium
//   node web/test/smoke.mjs            (SMOKE_CHANNEL=msedge to use Edge)
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const { chromium } = await import('playwright').catch(() => import('playwright-core'));

const root = path.resolve(process.env.SMOKE_ROOT || path.join(path.dirname(fileURLToPath(import.meta.url)), '..'));
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.svg': 'image/svg+xml', '.webmanifest': 'application/manifest+json' };

const server = http.createServer((req, res) => {
  let p = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  if (p.endsWith('/')) p += 'index.html';
  const f = path.join(root, p);
  if (!f.startsWith(root) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) {
    res.writeHead(404);
    res.end();
    return;
  }
  res.writeHead(200, { 'content-type': types[path.extname(f)] || 'application/octet-stream' });
  fs.createReadStream(f).pipe(res);
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const origin = 'http://127.0.0.1:' + server.address().port;

const samples = [
  {
    name: 'loader.vbs', want: 'malicious',
    body: 'Dim s\r\ns = "powershell -nop -w hidden -enc VwByAGkAdABlAC0ASABvAHMAdAAgAGgAaQA="\r\nCreateObject("WScript.Shell").Run s, 0\r\n',
  },
  {
    name: 'invoice.pdf', want: 'malicious',
    body: '%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n2 0 obj\n<< /S /Launch /Win << /F (cmd.exe) /P (/c echo smoke) >> >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n',
  },
  { name: 'notes.txt', want: null, body: 'a plain text file' },
];

const failures = [];
const fail = (m) => { failures.push(m); console.error('FAIL', m); };

const browser = await chromium.launch(process.env.SMOKE_CHANNEL ? { channel: process.env.SMOKE_CHANNEL } : {});
const context = await browser.newContext();
const requests = [];
context.on('request', (r) => requests.push({ url: r.url(), at: Date.now() }));
const page = await context.newPage();
const consoleErrors = [];
page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
page.on('pageerror', (e) => consoleErrors.push(String(e)));

await page.goto(origin + '/');
await page.waitForFunction(() => /engine \d/.test(document.getElementById('engine-version').textContent), null, { timeout: 60000 });
const loaded = Date.now();

await page.setInputFiles('#file-input', samples.map((s) => ({ name: s.name, mimeType: 'application/octet-stream', buffer: Buffer.from(s.body) })));
await page.waitForFunction((n) => items.length === n && items.every((i) => i.state === 'done' || i.state === 'error'), samples.length, { timeout: 120000 });
const results = await page.evaluate(() => items.map((i) => ({ name: i.name, state: i.state, verdict: i.report && i.report.verdict, error: i.error, files: i.result && i.result.files ? i.result.files.length : 0, id: i.id })));
for (const s of samples) {
  const r = results.find((x) => x.name === s.name);
  if (!r || r.state !== 'done') fail(`${s.name}: not analysed (${r && r.error})`);
  else if (s.want && r.verdict !== s.want) fail(`${s.name}: verdict ${r.verdict}, want ${s.want}`);
  else console.log('ok', s.name, r.verdict);
}

// The report view of the first file is shown, with text only.
const shown = await page.textContent('#report');
if (!shown.includes('MALICIOUS') || !shown.includes('T1059.001')) fail('report view does not show the verdict and ATT&CK IDs');

// Recovered files: the ZIP is built and encrypted.
const zip = await page.evaluate(async () => {
  const it = items[0];
  const m = await call({ type: 'zip', id: it.id });
  const z = new Uint8Array(m.bytes);
  return { len: z.length, magic: z[0] === 0x50 && z[1] === 0x4b, encrypted: (z[6] & 1) === 1 };
});
if (!zip.magic || !zip.encrypted) fail('recovered-files ZIP is not an encrypted ZIP: ' + JSON.stringify(zip));

// The worker cannot reach the network once the engine is loaded.
const lock = await page.evaluate(() => new Promise((resolve) => {
  const w = new Worker('worker.js');
  w.onmessage = (ev) => {
    if (ev.data.type !== 'ready') return;
    w.onmessage = (e2) => { resolve(e2.data.message || e2.data.type); w.terminate(); };
    w.postMessage({ type: 'zip', seq: 1, id: 999999 });
  };
  w.postMessage({ type: 'init' });
}));
if (!/no longer available/.test(lock)) fail('unexpected worker answer: ' + lock);

const offOrigin = requests.filter((r) => !r.url.startsWith(origin + '/') && !r.url.startsWith('blob:') && !r.url.startsWith('data:'));
if (offOrigin.length) fail('requests left the page origin: ' + offOrigin.map((r) => r.url).join(', '));
const during = requests.filter((r) => r.at > loaded && !/\/(worker\.js|wasm_exec\.js|maldoctrace\.wasm)$/.test(r.url));
if (during.length) fail('requests during the analysis: ' + during.map((r) => r.url).join(', '));
const csp = consoleErrors.filter((e) => /Content Security Policy|Refused/.test(e));
if (csp.length) fail('CSP violations: ' + csp.join(' | '));

await browser.close();
server.close();
if (failures.length) {
  console.error(failures.length + ' failure(s)');
  process.exit(1);
}
console.log('web smoke test passed: ' + requests.length + ' requests, all same-origin');
