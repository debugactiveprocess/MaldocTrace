// MaldocTrace in the browser: the page side. The analysis runs in
// worker.js; this file handles files, options, the report view and the
// downloads. Everything taken from a sample is put in the page as text
// (textContent, never innerHTML), so nothing in a report can run.
'use strict';

const MAX_FILE = 64 * 1024 * 1024; // same limit as the engine's browser build
const KEEP_REPORTS = 20; // reports kept in the worker for the ZIP download
const ATTACK_URL = 'https://attack.mitre.org/techniques/';

const $ = (id) => document.getElementById(id);

// el builds an element: el('div', {class: 'x'}, 'text', child, ...).
function el(tag, attrs, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') n.className = v;
    else if (k === 'text') n.textContent = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c === undefined || c === null || c === false) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

function size(n) {
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  return (n / 1024 / 1024).toFixed(1) + ' MB';
}

function hex(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
}

// Defanged form of an indicator, for display and for "copy defanged".
function defang(type, v) {
  if (!['url', 'domain', 'ipv4', 'ipv6', 'email'].includes(type)) {
    // Commands and paths: defang the URLs they contain.
    return v.replace(/\b(?:https?|ftp):\/\/[^\s"'<>]+/gi, (u) => defang('url', u));
  }
  let s = v.replace(/^http/i, (m) => (m[0] === 'H' ? 'HXXP' : 'hxxp')).replace(/^ftp/i, 'fxp');
  s = s.replace(/@/g, '[@]');
  // Dots of the host only (keep paths readable).
  const m = s.match(/^([a-z]+:\/\/)?([^/?#]*)(.*)$/i);
  if (!m) return s.replace(/\./g, '[.]');
  return (m[1] || '') + m[2].replace(/\./g, '[.]') + m[3];
}

function download(name, data, type) {
  const blob = data instanceof Blob ? data : new Blob([data], { type: type || 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = el('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}

function copy(text, btn) {
  navigator.clipboard.writeText(text).then(() => {
    const old = btn.textContent;
    btn.textContent = 'copied';
    setTimeout(() => { btn.textContent = old; }, 1200);
  });
}

// ---- Worker ---------------------------------------------------------------

let worker = null;
let workerReady = null;
let engine = { version: '', commit: '' };
let seq = 0;
const pending = new Map();

function startWorker() {
  worker = new Worker('worker.js');
  workerReady = new Promise((resolve, reject) => {
    worker.onmessage = (ev) => {
      const m = ev.data;
      if (m.type === 'ready') {
        engine = { version: m.version, commit: m.commit };
        showVersion();
        resolve();
        return;
      }
      const p = pending.get(m.seq);
      if (!p) return;
      pending.delete(m.seq);
      if (m.type === 'error') p.reject(new Error(m.message));
      else p.resolve(m);
    };
    worker.onerror = (e) => {
      const err = new Error('the analysis engine stopped' + (e.message ? ': ' + e.message : ' (out of memory?)'));
      reject(err);
      for (const p of pending.values()) p.reject(err);
      pending.clear();
    };
  });
  worker.postMessage({ type: 'init' });
}

function restartWorker() {
  if (worker) worker.terminate();
  for (const p of pending.values()) p.reject(new Error('stopped'));
  pending.clear();
  for (const it of items) it.id = null; // reports in the old worker are gone
  startWorker();
}

function call(msg, transfer) {
  return workerReady.then(() => new Promise((resolve, reject) => {
    msg.seq = ++seq;
    pending.set(msg.seq, { resolve, reject });
    worker.postMessage(msg, transfer || []);
  }));
}

function showVersion() {
  const v = engine.version || 'dev';
  $('engine-version').textContent = 'engine ' + v;
  const f = $('footer-version');
  f.textContent = '';
  const rel = 'https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v' + v;
  f.append('MaldocTrace ', el('a', { href: rel, rel: 'noopener noreferrer' }, v));
  if (engine.commit) {
    f.append(' (', el('a', { href: 'https://github.com/debugactiveprocess/MaldocTrace/commit/' + engine.commit, rel: 'noopener noreferrer' }, engine.commit.slice(0, 7)), ')');
  }
}

// ---- Files and queue ------------------------------------------------------

const items = []; // {file, name, size, hashes, state, result, report, id, error, row}
let selected = null;
let running = false;
let stopTimer = null;

function options() {
  const o = {
    passwords: $('opt-passwords').value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
    timeout_sec: parseInt($('opt-timeout').value, 10) || 60,
    input_format: $('opt-format').value,
    max_depth: parseInt($('opt-depth').value, 10) || 8,
  };
  const steps = parseInt($('opt-steps').value, 10);
  if (steps > 0) o.max_steps = steps;
  return o;
}

async function hashes(it, bytes) {
  const [s1, s256] = await Promise.all([crypto.subtle.digest('SHA-1', bytes), crypto.subtle.digest('SHA-256', bytes)]);
  it.hashes = { md5: self.md5(new Uint8Array(bytes)), sha1: hex(s1), sha256: hex(s256) };
}

async function addFiles(fileList) {
  const files = Array.from(fileList);
  if (!files.length) return;
  for (const f of files) {
    const it = { file: f, name: f.name, size: f.size, state: 'queued' };
    items.push(it);
    if (f.size > MAX_FILE) {
      it.state = 'error';
      it.error = 'The file is ' + size(f.size) + '; the browser version accepts up to 64 MB. Use the command-line tool for larger files.';
    } else {
      it.bytes = await f.arrayBuffer();
      await hashes(it, it.bytes);
    }
  }
  renderBatch();
  if (!selected) select(items[items.length - files.length]);
  else renderSelected();
  runQueue();
}

async function runQueue() {
  if (running) return;
  running = true;
  $('cancel').hidden = false;
  while (true) {
    const it = items.find((x) => x.state === 'queued');
    if (!it) break;
    it.state = 'running';
    renderBatch();
    if (it === selected) renderSelected();
    const opts = options();
    // The engine stops itself at the time limit; the worker is terminated
    // if it does not come back shortly after.
    stopTimer = setTimeout(() => restartWorker(), (opts.timeout_sec + 20) * 1000);
    try {
      const bytes = it.bytes.slice(0);
      const m = await call({ type: 'analyze', bytes, name: it.name, options: opts }, [bytes]);
      it.result = JSON.parse(m.result);
      it.report = JSON.parse(it.result.json);
      it.id = m.id;
      it.state = 'done';
      releaseOld();
    } catch (e) {
      it.state = 'error';
      it.error = e.message === 'stopped'
        ? 'Stopped: the analysis did not finish within the time limit, or you stopped it.'
        : e.message;
    } finally {
      clearTimeout(stopTimer);
    }
    renderBatch();
    if (it === selected) renderSelected();
  }
  running = false;
  $('cancel').hidden = true;
}

function releaseOld() {
  const kept = items.filter((x) => x.id);
  for (const x of kept.slice(0, Math.max(0, kept.length - KEEP_REPORTS))) {
    worker.postMessage({ type: 'release', id: x.id });
    x.id = null;
  }
}

function select(it) {
  selected = it;
  renderBatch();
  renderSelected();
}

// ---- Batch table ------------------------------------------------------------

function verdictTag(it) {
  if (it.state === 'done') return el('span', { class: 'tag ' + it.report.verdict }, it.report.verdict);
  if (it.state === 'error') return el('span', { class: 'error' }, 'error');
  return el('span', { class: 'muted' }, it.state === 'running' ? 'analysing…' : 'queued');
}

function renderBatch() {
  $('batch').hidden = items.length < 2;
  const body = $('batch-rows');
  body.textContent = '';
  for (const it of items) {
    const tr = el('tr', { class: it === selected ? 'sel' : '', onclick: () => select(it) },
      el('td', {}, it.name),
      el('td', {}, size(it.size)),
      el('td', {}, verdictTag(it)),
      el('td', { class: 'm' }, it.state === 'done' ? String(it.report.risk_score) : ''),
      el('td', { class: 'm' }, it.hashes ? it.hashes.sha256 : ''));
    body.append(tr);
  }
}

// ---- Report view --------------------------------------------------------------

function renderSelected() {
  const root = $('report');
  root.textContent = '';
  const it = selected;
  if (!it) return;
  root.append(summaryCard(it));
  if (it.state === 'done') root.append(reportCard(it));
}

function summaryCard(it) {
  const r = it.report;
  let cls = 'v-running', label = 'Analysing…', score = '';
  if (it.state === 'done') { cls = 'v-' + r.verdict; label = r.verdict.toUpperCase(); score = r.risk_score; }
  else if (it.state === 'error') { cls = 'v-error'; label = 'Analysis failed'; }
  else if (it.state === 'queued') { label = 'Queued'; }
  const verdict = el('div', { class: 'verdict ' + cls },
    el('div', { class: 'lbl' }, 'Verdict'),
    el('div', { class: 'v' }, label));
  if (score !== '') {
    verdict.append(el('div', { class: 'score' }, 'risk ' + score + ' / 100'),
      el('div', { class: 'bar' }, el('i', { style: null })));
    verdict.querySelector('.bar i').style.width = Math.max(2, score) + '%';
  }
  const meta = el('div', { class: 'meta' });
  const kv = (k, v) => meta.append(el('div', {}, el('div', { class: 'k' }, k), el('div', {}, v)));
  kv('File', it.name);
  kv('Size', size(it.size));
  if (r) {
    kv('Format', r.format || '-');
    kv('Status', r.status + (r.macros && r.macros !== 'absent' ? ', macros ' + r.macros : ''));
  }
  if (it.hashes) {
    meta.append(el('div', { class: 'hashes' },
      el('span', { class: 'hk' }, 'MD5'), el('span', {}, it.hashes.md5),
      el('span', { class: 'hk' }, 'SHA-1'), el('span', {}, it.hashes.sha1),
      el('span', { class: 'hk' }, 'SHA-256'), el('span', {}, it.hashes.sha256)));
  }
  if (it.state === 'error') meta.append(el('p', { class: 'reasons error' }, it.error));
  if (r && r.verdict_reasons && r.verdict_reasons.length) {
    meta.append(el('ul', { class: 'reasons' }, r.verdict_reasons.map((x) => el('li', {}, x))));
  }
  return el('section', { class: 'card summary' }, verdict, meta);
}

function reportCard(it) {
  const base = it.name.replace(/[^\w.-]+/g, '_');
  const panes = {
    report: el('div', { class: 'pane' }, reportSections(it.report, it, true)),
    text: el('div', { class: 'pane' }, el('pre', { class: 'code full' }, it.result.text)),
    json: el('div', { class: 'pane' }, el('pre', { class: 'code full' }, it.result.json)),
  };
  const tabs = el('div', { class: 'tabs' });
  const body = el('div', {});
  const show = (name) => {
    for (const b of tabs.querySelectorAll('.tab')) b.classList.toggle('on', b.dataset.pane === name);
    body.textContent = '';
    body.append(panes[name]);
  };
  for (const [name, label] of [['report', 'Report'], ['text', 'Text output'], ['json', 'JSON']]) {
    const b = el('button', { class: 'tab', onclick: () => show(name) }, label);
    b.dataset.pane = name;
    tabs.append(b);
  }
  tabs.append(el('div', { class: 'downloads' },
    el('button', { class: 'btn small', onclick: () => download(base + '.report.json', it.result.json, 'application/json') }, 'JSON'),
    el('button', { class: 'btn small', onclick: () => download(base + '.report.txt', it.result.text, 'text/plain') }, 'Text'),
    el('button', { class: 'btn small', onclick: () => download(base + '.stix.json', it.result.stix, 'application/json') }, 'STIX 2.1'),
    el('button', { class: 'btn small', onclick: () => download(base + '.misp.json', it.result.misp, 'application/json') }, 'MISP')));
  show('report');
  return el('section', { class: 'card' }, tabs, body);
}

function section(title, ...content) {
  return el('div', { class: 'sec' }, el('h3', {}, title), ...content);
}

function collapsible(title, open, ...content) {
  return el('details', { class: 'sec', open }, el('summary', {}, el('h3', {}, title)), ...content);
}

function attackChips(ids) {
  if (!ids || !ids.length) return null;
  return el('div', { class: 'atts' }, ids.map((id) => el('a', {
    class: 'att', href: ATTACK_URL + id.replace('.', '/') + '/', rel: 'noopener noreferrer', title: 'MITRE ATT&CK ' + id,
  }, id)));
}

function reportSections(r, it, top) {
  const out = [];
  if (top && r.chain && r.chain.children && r.chain.children.length) out.push(section('Execution chain', chainView(r.chain)));
  if (r.static_findings && r.static_findings.length) {
    out.push(section('Findings', r.static_findings.map((f) => el('div', { class: 'find' },
      el('span', { class: 'dot d-' + f.severity }),
      el('div', {},
        el('div', { class: 'ttl' }, f.detail || f.kind),
        el('div', { class: 'sub' }, f.kind + ' · ' + f.severity + ' · ' + f.location + (f.target ? ' · ' + clip(f.target, 300) : ''))),
      attackChips(f.attack)))));
  }
  if (r.commands && r.commands.length) {
    out.push(section('Commands', r.commands.map((c) => el('div', { class: 'find' },
      el('span', { class: 'dot d-high' }),
      el('div', {},
        el('div', { class: 'sub' }, c.id + ' · ' + c.kind + ' · ' + c.receiver + '.' + c.method + ' · ' + c.execution),
        el('pre', { class: 'code' }, c.command_line)),
      attackChips(c.attack)))));
  }
  if (r.indicators && r.indicators.length) out.push(section('Indicators', indicatorTable(r.indicators)));
  if (r.shortcut) out.push(section('Windows shortcut', kvTable(r.shortcut, ['command_line', 'target', 'arguments', 'working_dir', 'icon_location', 'show_command', 'description', 'idlist_path', 'local_base_path', 'network_share', 'relative_path', 'machine_id', 'droid_mac', 'drive_serial', 'target_created', 'target_modified', 'overlay_size'])));
  if (r.pdf) out.push(section('PDF document', kvTable(Object.assign({}, r.pdf, { encryption: r.pdf.encryption ? JSON.stringify(r.pdf.encryption) : '', triggers: (r.pdf.triggers || []).join('\n') }), ['version', 'pages', 'objects', 'object_streams', 'encryption', 'triggers', 'scripts', 'launches', 'links', 'embedded_files'])));
  if (r.decoded_payloads && r.decoded_payloads.length) {
    out.push(collapsible('Decoded payloads (' + r.decoded_payloads.length + ')', r.decoded_payloads.length <= 4,
      r.decoded_payloads.map((p) => el('div', { class: 'child' },
        el('div', { class: 'sub mono' }, p.id + ' · ' + p.kind + ' · ' + (p.size || 0) + ' bytes' + (p.sha256 ? ' · sha256 ' + p.sha256 : '')),
        p.file_type ? el('div', { class: 'ttl' }, p.file_type) : null,
        (p.facts || []).concat(p.details || []).length
          ? el('ul', { class: 'facts' }, (p.facts || []).concat(p.details || []).map((f) => el('li', {}, f)))
          : null,
        el('pre', { class: 'code' }, clip(p.normalized_content || p.content || '', 200000))))));
  }
  if (r.decoded_strings && r.decoded_strings.length) {
    const list = r.decoded_strings.slice(0, 500);
    out.push(collapsible('Decoded strings (' + r.decoded_strings.length + ')', false,
      el('pre', { class: 'code' }, list.map((d) => d.value).join('\n') + (r.decoded_strings.length > list.length ? '\n… (all of them in the JSON report)' : ''))));
  }
  if (top) {
    const files = it.result.files || [];
    if (files.length) out.push(section('Recovered files', recoveredFiles(it, files)));
  }
  if (r.children && r.children.length) {
    out.push(section('Files found inside (' + r.children.length + ')', r.children.map((c) => {
      const cr = c.report;
      if (!cr) return null;
      return el('details', { class: 'child' },
        el('summary', {}, (cr.file && cr.file.name) || c.name, ' ', el('span', { class: 'tag ' + cr.verdict }, cr.verdict), ' ', el('span', { class: 'muted' }, c.source + ' · ' + (cr.format || ''))),
        el('div', { class: 'pane' }, reportSections(cr, it, false)));
    })));
  }
  if (r.diagnostics && r.diagnostics.length) {
    out.push(collapsible('Diagnostics (' + r.diagnostics.length + ')', false,
      el('pre', { class: 'code' }, r.diagnostics.map((d) => d.severity + ' [' + d.stage + '] ' + d.message).join('\n'))));
  }
  if (!out.length) out.push(el('p', { class: 'muted' }, 'Nothing to show beyond the verdict. Checked: ' + (r.checks || []).join(', ')));
  return out;
}

function clip(s, n) {
  s = String(s);
  return s.length > n ? s.slice(0, n) + '…' : s;
}

function chainView(root) {
  const ul = el('ul', { class: 'chain' });
  const walk = (l, depth) => {
    const parts = [el('span', { class: 'how' }, ' '.repeat(depth * 3) + (depth ? '└─ ' : '') + '[' + l.id + '] '), el('span', { class: 'ty' }, l.type || '')];
    if (l.name) parts.push(' ', l.name);
    if (l.reached_by && depth) parts.push(el('span', { class: 'how' }, ' ← ' + l.reached_by));
    if (l.verdict && (l.verdict === 'malicious' || l.verdict === 'suspicious')) parts.push(el('span', { class: 'tag ' + l.verdict }, l.verdict));
    if (l.findings && l.findings.length) parts.push(el('span', { class: 'how' }, ' · ' + l.findings.join(', ')));
    ul.append(el('li', {}, parts));
    for (const c of l.children || []) walk(c, depth + 1);
  };
  walk(root, 0);
  return ul;
}

function indicatorTable(list) {
  const rows = list.slice(0, 1000).map((i) => {
    const d = defang(i.type, i.value);
    const raw = el('button', { class: 'btn small', onclick: (e) => copy(i.value, e.target) }, 'copy');
    const fanged = el('button', { class: 'btn small', onclick: (e) => copy(d, e.target) }, 'copy defanged');
    return el('tr', {},
      el('td', { class: 'nw' }, el('span', { class: 'kind' }, i.type)),
      el('td', { class: 'm' }, d),
      el('td', { class: 'nw' }, i.discovery || ''),
      el('td', { class: 'nw' }, raw, ' ', fanged));
  });
  const all = (fn) => list.map((i) => fn(i)).join('\n');
  return [
    el('div', { class: 'muted' }, 'Shown defanged. ',
      el('button', { class: 'btn small', onclick: (e) => copy(all((i) => i.value), e.target) }, 'copy all'), ' ',
      el('button', { class: 'btn small', onclick: (e) => copy(all((i) => defang(i.type, i.value)), e.target) }, 'copy all defanged')),
    el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'Type'), el('th', {}, 'Value'), el('th', {}, 'Seen'), el('th', {}, ''))), el('tbody', {}, rows)),
  ];
}

function kvTable(obj, keys) {
  const box = el('div', { class: 'kv' });
  for (const k of keys) {
    const v = obj[k];
    if (v === undefined || v === null || v === '' || v === 0 || (Array.isArray(v) && !v.length)) continue;
    box.append(el('div', { class: 'k' }, k.replace(/_/g, ' ')), el('div', { class: 'vv' }, typeof v === 'object' ? JSON.stringify(v) : String(v)));
  }
  return box;
}

function recoveredFiles(it, files) {
  const confirm = el('input', { type: 'checkbox', id: 'confirm-zip' });
  const btn = el('button', { class: 'btn', disabled: true }, 'Download ZIP (password: infected)');
  confirm.addEventListener('change', () => { btn.disabled = !confirm.checked || !it.id; });
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    try {
      const m = await call({ type: 'zip', id: it.id });
      download(it.name.replace(/[^\w.-]+/g, '_') + '.recovered.zip', new Uint8Array(m.bytes), 'application/zip');
    } catch (e) {
      btn.after(el('span', { class: 'error' }, ' ' + e.message));
    } finally {
      btn.disabled = !confirm.checked;
    }
  });
  const rows = files.map((f) => el('tr', {},
    el('td', { class: 'm' }, f.name), el('td', {}, f.kind), el('td', {}, f.file_type || ''), el('td', {}, size(f.size)), el('td', { class: 'm' }, f.sha256)));
  return [
    el('p', { class: 'warnline' }, 'These are the payloads and files the sample decodes or drops. They may be live malware: open them only in an isolated analysis environment. The ZIP is encrypted with the password "infected" so antivirus software and mail filters leave it alone.'),
    el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'File'), el('th', {}, 'Kind'), el('th', {}, 'Type'), el('th', {}, 'Size'), el('th', {}, 'SHA-256'))), el('tbody', {}, rows)),
    el('p', {}, el('label', {}, confirm, ' I understand these files may be malicious'), ' ', btn),
    it.id ? null : el('p', { class: 'muted' }, 'Analyse the file again to download its recovered files (only the last ' + KEEP_REPORTS + ' reports are kept).'),
  ];
}

// ---- Wiring ---------------------------------------------------------------------

function wire() {
  const drop = $('drop');
  $('file-input').addEventListener('change', (e) => { addFiles(e.target.files); e.target.value = ''; });
  for (const t of ['dragenter', 'dragover']) drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add('over'); });
  for (const t of ['dragleave', 'drop']) drop.addEventListener(t, () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); addFiles(e.dataTransfer.files); });
  // Dropping a file anywhere else must not make the browser open it.
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => e.preventDefault());
  $('cancel').addEventListener('click', () => {
    for (const it of items) if (it.state === 'queued') { it.state = 'error'; it.error = 'Stopped before it started.'; }
    restartWorker();
  });
  $('dl-batch').addEventListener('click', () => {
    const done = items.filter((x) => x.state === 'done').map((x) => x.report);
    download('maldoctrace-reports.json', JSON.stringify(done, null, 2), 'application/json');
  });
  startWorker();
  if ('serviceWorker' in navigator && location.protocol === 'https:') {
    // The page comes from the offline cache, so after a release it is still
    // the old one until the new service worker takes over. Show the new page
    // then, unless files were added: a reload would lose their reports.
    if (navigator.serviceWorker.controller) {
      navigator.serviceWorker.addEventListener('controllerchange', () => {
        if (items.length === 0) location.reload();
        else $('engine-version').textContent += ' (new version available: reload the page)';
      }, { once: true });
    }
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }
}

wire();
