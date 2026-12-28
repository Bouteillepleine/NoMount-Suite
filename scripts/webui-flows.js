#!/usr/bin/env node
// What a tap leads to: the whole page on a small stand-in DOM, with faked command answers.
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const WEBROOT = path.join(process.argv[2] || path.join(__dirname, '..'), 'module', 'webroot');
const html = fs.readFileSync(path.join(WEBROOT, 'index.html'), 'utf8');
const PARTS = [...html.matchAll(/<script src="([^"]+)"><\/script>/g)].map((m) => m[1]);
const BOOT = '11111111-2222-3333-4444-555555555555';
let bad = 0;
const FAULTS = [];
process.on('unhandledRejection', (e) => FAULTS.push(String((e && e.stack) || e)));
function check(what, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) bad++;
  console.log((ok ? 'ok   ' : 'FAIL ') + what + (ok ? '' : ': got ' + JSON.stringify(got) + ', want ' + JSON.stringify(want)));
}

class Node {
  constructor(id, cls) {
    this.id = id || ''; this.attrs = {}; this.html = ''; this.kids = []; this.on = {}; this.set = new Set(cls || []);
    this.hidden = false; this.disabled = false; this.value = ''; this.title = ''; this.style = {}; this.dataset = {};
    this.scrollTop = this.clientHeight = this.scrollHeight = this.scrollWidth = this.clientWidth = 0;
    const set = this.set;
    this.classList = { add: (c) => set.add(c), remove: (c) => set.delete(c), contains: (c) => set.has(c),
      toggle: (c, on) => { const v = on === undefined ? !set.has(c) : !!on; if (v) set.add(c); else set.delete(c); return v; } };
  }
  get className() { return [...this.set].join(' '); }
  set className(v) { this.set.clear(); String(v).split(/\s+/).filter(Boolean).forEach((c) => this.set.add(c)); }
  get innerHTML() { return this.html; }
  set innerHTML(v) { this.html = String(v); this.kids = []; }
  // Good enough to read what the page wrote: markup dropped, buttons it appended included.
  get textContent() {
    const own = this.html.replace(/<[^>]+>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
    return own + this.kids.map((k) => (typeof k === 'string' ? k : k.textContent)).join('');
  }
  set textContent(v) { this.kids = []; this.html = String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
  get childNodes() { return this.kids; }
  append(...k) { this.kids.push(...k); }
  replaceChildren(...k) { this.html = ''; this.kids = k; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  hasAttribute(k) { return k in this.attrs; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(e, f) { (this.on[e] = this.on[e] || []).push(f); }
  querySelector() { return null; }
  querySelectorAll() { return []; }
  closest() { return null; }
  focus() {} select() {} blur() {} click() {} remove() {} scrollIntoView() {}
}

const JSONOF = (o) => JSON.stringify(o);
function report(checks, extra) {
  const n = (v) => checks.filter((c) => c.verdict === v).length;
  const now = Date.now();
  return Object.assign({ kind: 'check', ts: Math.floor(now / 1000), started_ms: now, suite: 'dev', engine: 36, engine_source: 'module',
    rules: 3, directories: 2, sections: ['plan', 'device'], boot: BOOT, verdict: '', checks,
    summary: { fail: n('fail'), reboot: 0, unmeasured: 0, warn: n('warn'), pass: n('pass'), not_applicable: 0, note: 0, accepted: 0,
      open_failures: n('fail'), complete: true } }, extra || {});
}
const row = (id, verdict, more) => Object.assign({ id, section: 'device', name: id.replace(/-/g, ' '), verdict, severity: 'attention',
  evidence: 'seen', meaning: 'Meaning of ' + id + '.', oracle: null, owner: null }, more || {});

// `answers` is a list of [pattern, answer]; the first that matches a command wins.
async function page(opt = {}) {
  const ids = {}, asked = [], store = new Map(Object.entries(opt.store || {}));
  const HID = new Set([...html.matchAll(/<[^>]*\bid="([^"]+)"[^>]*\shidden[\s>]/g)].map((m) => m[1]));
  const $ = (id) => {
    if (!ids[id]) {
      const tag = html.match(new RegExp('<[^>]*\\bid="' + id + '"[^>]*>'));
      if (!tag) return null;
      ids[id] = new Node(id, ((tag[0].match(/class="([^"]*)"/) || [])[1] || '').split(/\s+/).filter(Boolean));
      ids[id].hidden = HID.has(id);
    }
    return ids[id];
  };
  const tabs = ['status', 'hiding', 'rules', 'diag'];
  const navb = tabs.map((t) => { const b = $('nb-' + t); b.setAttribute('data-arg', t); return b; });
  const on = {}, won = {};
  const doc = new Node('document');
  Object.assign(doc, { hidden: false, body: new Node('body'), documentElement: new Node('html'), activeElement: new Node(),
    getElementById: $, createElement: () => new Node(), addEventListener: (e, f) => (on[e] = on[e] || []).push(f), removeEventListener() {},
    querySelector: (q) => (q === '.tab.on' ? tabs.map((t) => $('tab-' + t)).find((p) => p.set.has('on')) || null
      : q === '.navb.on' ? navb.find((b) => b.set.has('on')) || null : null),
    querySelectorAll: (q) => (q === '.tab' ? tabs.map((t) => $('tab-' + t)) : q === '.navb' ? navb : []) });
  const storage = { getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) };
  const hist = { at: 0, len: 1, state: null, left: false,
    pushState(st) { this.at++; this.len = this.at + 1; this.states = (this.states || [null]).slice(0, this.at).concat([st]); this.state = st; },
    back() { setTimeout(() => {
      if (!this.at) { this.left = true; return; }
      this.at--; this.state = this.states[this.at]; (won.popstate || []).forEach((f) => f({ state: this.state })); }, 0); } };
  const answers = (opt.answers || []).concat([
    [/^echo %41$/, '%41'], [/ro\.product\.cpu\.abi/, 'arm64-v8a'], [/^\/system\/bin\/cat \/proc\/sys\/kernel\/random\/boot_id$/, BOOT],
    [/md5sum$/, '0'.repeat(32) + '  -'], [/nm' v /, '36 1.36.18'],
    [/ plan 2>/, 'inject /system/etc/a <- /data/adb/modules/m/system/etc/a [m]'],
    [/ vfs list$/, '/system/etc/a -> /data/adb/modules/m/system/etc/a'], [/ uid list$/, 'no blocked apps'],
    [/ uid isolated$/, 'both'], [/ uid ksu$/, 'follow KernelSU DenyList\toff'], [/ module list$/, "take over other modules' mounts: on"],
    [/for d in \/data\/adb\/modules/, 'm|on|0|M\ndone=1'], [/pm-reboot\.list/, 'apk 0\nupd 0'], [/sucompat=/, 'sucompat=1\nksud=1\nfp=x\nse=Enforcing\nbootid=' + BOOT + '\ndone=1'],
    [/D=\/data\/adb\/nomount\/disabled/, '0'], [/nomount\/bootcount/, '0'], [/guard\.ts/, '1'], [/\$N\/probation/, '00'],
    [/cat \/data\/adb\/nomount\/audit\.json/, () => JSONOF(p.report)], [/ check --json --write$/, () => { p.report = p.next ? p.next() : report([]); return JSONOF(p.report); }],
  ]);
  const reply = (cmd) => {
    const hit = answers.find(([re]) => re.test(cmd));
    const a = !hit ? '' : typeof hit[1] === 'function' ? hit[1](cmd) : hit[1];
    return typeof a === 'string' ? { rc: 0, out: a, err: '' } : Object.assign({ rc: 0, out: '', err: '', ms: 0 }, a);
  };
  const w = { innerWidth: 360, scrollY: 0, scrollTo() {}, addEventListener: (e, f) => (won[e] = won[e] || []).push(f),
    getSelection: () => ({ isCollapsed: true }), history: opt.noHistory ? undefined : hist };
  w.ksu = { exec(cmd, o, cb) {
    if (cmd.startsWith('(\n')) cmd = cmd.slice(2, -2);
    asked.push(cmd);
    const a = reply(cmd);
    setTimeout(() => w[cb](a.rc, a.out, a.err), a.ms || 0);
  } };
  const box = vm.createContext({ window: w, document: doc, console, setTimeout, clearTimeout, atob, TextDecoder, Uint8Array, history: w.history,
    localStorage: storage, sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} }, location: { reload() {} },
    navigator: { language: 'en', userActivation: { hasBeenActive: opt.tapped !== false } }, requestAnimationFrame: (f) => setTimeout(f, 0),
    getComputedStyle: () => ({ overflowX: 'visible' }), MutationObserver: function () {} });
  const p = { report: opt.report || report([]), next: opt.next, $, asked, store, doc, hist,
    run: (src) => vm.runInContext(src, box),
    btn: (a) => { const b = new Node(); Object.entries(a || {}).forEach(([k, v]) => b.setAttribute(k, v)); return b; },
    text: (id) => $(id).textContent.replace(/\s+/g, ' ').trim(),
    sent: (re) => asked.filter((c) => re.test(c)).length,
    open: () => !$('confirm').hidden,
    title: () => ($('confirm').hidden ? null : $('cfTitle').textContent),
    // Wait out the moment in which a new pop-up ignores taps.
    async yes() { await p.wait(420); $('cfYes').onclick(); await p.idle(); },
    async no() { await p.wait(420); $('cfNo').onclick(); await p.idle(); },
    wait: (ms) => new Promise((r) => setTimeout(r, ms)),
    // Until no command has been asked for a moment.
    async idle() { let n = -1; while (n !== asked.length) { n = asked.length; await p.wait(60); } } };
  for (const f of PARTS) vm.runInContext(fs.readFileSync(path.join(WEBROOT, f), 'utf8'), box, { filename: f });
  await p.idle();
  return p;
}

const TESTS = [];
const test = (f) => TESTS.push(f);

test(async () => {
  const p = await page();
  const got = [];
  p.run('confirmAction("Stop hiding?", "a", "Stop hiding")').then((v) => got.push(['first', v]));
  p.run('confirmAction("Reboot now?", "b", "Reboot")').then((v) => got.push(['second', v]));
  await p.wait(0);
  check('a second pop-up waits for the first', [p.title(), got], ['Stop hiding?', []]);
  await p.yes();
  check('  the first got its own answer, then the second opens', [p.title(), got], ['Reboot now?', [['first', true]]]);
  p.$('cfYes').onclick(); await p.wait(0);
  check('  a double tap does not answer the second', [p.title(), got.length], ['Reboot now?', 1]);
  await p.no();
  check('  a later tap does', [p.title(), got[1]], [null, ['second', false]]);
});

(async () => {
  const only = process.env.ONLY ? TESTS.slice(Number(process.env.ONLY), Number(process.env.ONLY) + 1) : TESTS;
  for (const t of only) {
    try { await t(); } catch (e) { bad++; console.log('FAIL ' + ((e && e.stack) || e)); }
    if (FAULTS.length) { bad++; console.log('FAIL the page threw: ' + FAULTS.splice(0).join('\n')); }
  }
  console.log(bad ? '\n' + bad + ' failed' : '\nall passed');
  process.exit(bad ? 1 : 0);
})();
