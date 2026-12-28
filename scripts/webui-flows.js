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
process.on('beforeExit', () => { console.log('FAIL a test never finished'); process.exit(1); });
const FAULTS = [];
process.on('unhandledRejection', (e) => FAULTS.push(String((e && e.stack) || e)));
function check(what, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) bad++;
  console.log((ok ? 'ok   ' : 'FAIL ') + what + (ok ? '' : ': got ' + JSON.stringify(got) + ', want ' + JSON.stringify(want)));
}

// One simulated clock for the page and the tests: a busy machine changes nothing.
const clock = { t: Date.now(), n: 0, due: [], going: false };
function setTimeout(f, ms) {
  clock.due.push({ at: clock.t + Math.max(0, Number(ms) || 0), id: ++clock.n, f });
  if (!clock.going) { clock.going = true; setImmediate(tick); }
  return clock.n;
}
function clearTimeout(id) { clock.due = clock.due.filter((d) => d.id !== id); }
function tick() {
  const next = clock.due.sort((a, b) => a.at - b.at || a.id - b.id).shift();
  clock.going = !!next;
  if (!next) return;
  clock.t = next.at;
  setImmediate(tick);
  try { next.f(); } catch (e) { FAULTS.push(String((e && e.stack) || e)); }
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
  focus() {} select() {} blur() {} click() {} remove() {} scrollIntoView() {} scrollTo() {}
}

const JSONOF = (o) => JSON.stringify(o);
function report(checks, extra) {
  const n = (v) => checks.filter((c) => c.verdict === v).length;
  const now = clock.t;
  return Object.assign({ kind: 'check', ts: Math.floor(now / 1000), started_ms: now, suite: 'dev', engine: 36, engine_source: 'module',
    rules: 3, directories: 2, sections: ['plan', 'device'], boot: BOOT, verdict: '', checks,
    summary: { fail: n('fail'), reboot: 0, unmeasured: 0, warn: n('warn'), pass: n('pass'), not_applicable: 0, note: 0, accepted: 0,
      open_failures: n('fail'), complete: true } }, extra || {});
}
const row = (id, verdict, more) => Object.assign({ id, section: 'device', name: id.replace(/-/g, ' '), verdict, severity: 'attention',
  evidence: 'seen', meaning: 'Meaning of ' + id + '.', oracle: null, owner: null }, more || {});

// `answers` is a list of [pattern, answer]; the first that matches a command wins.
async function page(opt = {}) {
  let waiting = 0;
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
    back() { this.go(-1); },
    go(n) { setTimeout(() => {
      if (this.at + n < 0) { this.left = true; return; }
      this.at += n; this.state = this.states[this.at]; (won.popstate || []).forEach((f) => f({ state: this.state })); }, 0); } };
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
    waiting++;
    setTimeout(() => { waiting--; w[cb](a.rc, a.out, a.err); }, a.ms || 1);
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
    // Once a pop-up is open, wait out the moment in which it ignores taps.
    async answer(id) {
      for (let i = 0; i < 200 && !p.open(); i++) await p.wait(20);
      await p.wait(450);
      $(id).onclick();
      await p.idle();
    },
    yes: () => p.answer('cfYes'),
    no: () => p.answer('cfNo'),
    wait: (ms) => new Promise((r) => setTimeout(r, ms)),
    // Until every command is answered and no new one came for a while.
    async idle() {
      for (let quiet = 0, n = -1; quiet < 4; await p.wait(20)) {
        quiet = !waiting && n === asked.length ? quiet + 1 : 0;
        n = asked.length;
      }
    } };
  box.__now = () => clock.t;
  vm.runInContext('Date.now = __now', box);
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
  await p.wait(450); p.$('cfYes').onclick(); await p.wait(0);
  check('  the first got its own answer, then the second opens', [p.title(), got], ['Reboot now?', [['first', true]]]);
  p.$('cfYes').onclick(); await p.wait(0);
  check('  a double tap does not answer the second', [p.title(), got.length], ['Reboot now?', 1]);
  await p.no();
  check('  a later tap does', [p.title(), got[1]], [null, ['second', false]]);
});

// What a check asks for on this page: no watcher answers, so it runs `check` itself.
const CHECKED = / check --json --write$/;
const said = (n) => 'nomount reload: ' + n;
test(async () => {
  const both = () => report([row('hosts', 'warn'), row('old', 'warn')]);
  const p = await page({ report: both(), next: both, answers: [
    [/ reload$/, () => said('+3 ~0 -1 rules, +0 -0 binds, 0 failed, 12 skipped, 2 my_* change(s) apply at the next boot')],
  ] });
  p.next = () => report([row('hosts', 'warn')]);
  const n = p.sent(CHECKED), blanks = [];
  const list = p.$('findlist');
  Object.defineProperty(list, 'innerHTML', { get() { return this.html; }, set(v) { blanks.push(/Checking/.test(v)); this.html = v; } });
  await p.run('reloadRules')(p.btn());
  check('Reload says what it did', p.text('toast'), 'Reloaded · 3 files added, 1 removed · 2 wait for a reboot');
  await p.idle();
  check('  then one check runs', p.sent(CHECKED) - n, 1);
  check('  without emptying the list first', blanks.includes(true), false);
  check('  and the settled finding is gone', [/chk-hosts/.test(list.html), /chk-old/.test(list.html)], [true, false]);
});
test(async () => {
  const p = await page();
  const say = (out, rc, err) => p.run('reloadSaid')({ errno: rc || 0, stdout: out, stderr: err || '' });
  check('Reload in words', [
    say(said('+0 ~0 -0 rules, +0 -0 binds, 0 failed, 3 skipped')),
    say(said('+1 ~2 -3 rules, +0 -0 binds, 0 failed, 0 skipped')),
    say(said('+0 ~0 -0 rules, +2 -1 binds, 0 failed, 0 skipped')),
    say(said('+0 ~0 -0 rules, +0 -0 binds, 0 failed, 0 skipped, 1 my_* change(s) apply at the next boot')),
    say('nomount: 1 public.txt change(s) on absorbed paths apply at the next boot\n' + said('+0 ~1 -0 rules, +0 -0 binds, 0 failed, 0 skipped, 1 left to another writer, 2 saved whiteout(s) refused by the safety check')),
    say('nomount: 1 public.txt change(s) on absorbed paths apply at the next boot\n' + said('+0 ~0 -0 rules, +0 -0 binds, 0 failed, 5 skipped')),
    say('nomount: 1 public.txt change(s) on absorbed paths apply at the next boot\n' + said('+0 ~0 -0 rules, +0 -0 binds, 0 failed, 5 skipped, 2 my_* change(s) apply at the next boot')),
    say('something else'),
  ], ['Reloaded · nothing changed', 'Reloaded · 1 file added, 2 changed, 3 removed', 'Reloaded · 2 files added, 1 removed',
    'Reloaded · 1 waits for a reboot', 'Reloaded · 1 file changed · 1 waits for a reboot · 2 hidden paths refused by the safety check',
    'Reloaded · 1 waits for a reboot', 'Reloaded · 3 wait for a reboot', 'Reloaded']);
  check('  a partial one names what failed', say('', 3, 'nomount: WARNING 2 rule(s)\nnomount: failed /system/a'), 'Reloaded, but 2 rules could not be applied\n/system/a');
});
test(async () => {
  let state = '';
  const p = await page({ answers: [[/ public add '\/system\/a'$/, 'ok: 1 path(s) added - Reload to apply.'], [/ public list$/, () => '/system/a\t' + state],
    [/ reload$/, () => said('+0 ~0 -0 rules, +0 -0 binds, 0 failed, 1 skipped')]] });
  const add = async (s) => { state = s; await p.run('pubEdit')('add', '/system/a', p.btn()); return p.text('toast'); };
  check('Always visible says when it applies', [await add('applied'), await add('not applied yet - Reload'), await add('not applied yet - reboot'), await add('stays hidden: it replaces a stock file')],
    ['Kept visible. Apps already running keep their view until they restart.', 'Saved. It applies at the next boot', 'Saved. It applies at the next boot', 'Saved, but it stays hidden: it replaces a stock file']);
});
test(async () => {
  let mounts = 3;
  const fix = (label, arg) => ({ label, args: [arg], confirm: '', reload: false });
  const p = await page({ answers: [
      [/ absorb$/, () => { mounts = 0; return 'nomount absorb: 3 mount(s) absorbed as 3 rule(s), 0 ROM director(ies) emptied mountlessly, 0 failed'; }],
      [/for d in \/data\/adb\/modules/, () => 'm|on|' + mounts + '|M\ndone=1'],
      [/ reload$/, () => said('+1 ~0 -0 rules, +0 -0 binds, 0 failed, 0 skipped')],
    ] });
  p.report = report([row('mounted', 'fail', { fixes: [fix('Take over', 'absorb')] })]);
  await p.run('loadCheckCache')();
  let n = p.sent(CHECKED);
  await p.run('runFix')(p.btn({ 'data-fix': 0 }), null, 'mounted'); await p.idle();
  check('Take over on a finding', [p.text('toast'), p.sent(CHECKED) - n, /mountless/.test(p.$('modules').html)], ['Mounts taken over', 1, true]);
  p.report = report([row('unserved', 'warn', { fixes: [fix('Reload', 'reload')] })]);
  await p.run('loadCheckCache')();
  n = p.sent(CHECKED);
  await p.run('runFix')(p.btn({ 'data-fix': 0 }), null, 'unserved'); await p.idle();
  check('Reload on a finding', [p.text('toast'), p.sent(CHECKED) - n], ['Reloaded · 1 file added', 1]);
});
test(async () => {
  let mounts = 3;
  const p = await page({ answers: [
    [/ absorb$/, () => { mounts = 0; return 'nomount absorb: 3 mount(s) absorbed as 3 rule(s), 0 ROM director(ies) emptied mountlessly, 0 failed'; }],
    [/for d in \/data\/adb\/modules/, () => 'm|on|' + mounts + '|M\ndone=1'],
  ] });
  const has = () => />3 mounts</.test(p.$('modules').html);
  const before = has();
  p.run('abAbsorb')(p.btn()); await p.yes(); await p.idle();
  check('Take over updates the module rows too', [before, has()], [true, false]);
});
test(async () => {
  let took = 2, failed = 1;
  const p = await page({ answers: [[/ absorb$/, () => ({ out: 'nomount absorb: ' + took + ' mount(s) absorbed as ' + took + ' rule(s), 0 ROM director(ies) emptied mountlessly, ' + failed + ' failed',
    err: 'nomount: /system/a still has a mount on it after the unmount' })]] });
  p.report = report([row('mounted', 'fail', { fixes: [{ label: 'Take over', args: ['absorb'], confirm: '', reload: false }] })]);
  p.next = () => p.report;
  await p.run('loadCheckCache')();
  const said = () => [p.text('toast'), p.$('toast').className];
  const fix = async () => { await p.run('runFix')(p.btn({ 'data-fix': 0 }), null, 'mounted'); await p.idle(); return said(); };
  const button = async () => { p.run('abAbsorb')(p.btn()); await p.yes(); return said(); };
  check('Take over that failed in part', [await fix(), await button()],
    [['Mounts taken over · 1 failed', 'show bad'], ['Mounts taken over · 1 failed · see output', 'show bad']]);
  took = 0; failed = 3;
  check('  that failed whole', [await fix(), await button()],
    [['Nothing taken over · 3 failed', 'show bad'], ['Nothing taken over · 3 failed · see output', 'show bad']]);
  failed = 0;
  check('  that had nothing to do', [await fix(), await button()], [['Nothing taken over', 'show ok'], ['Nothing taken over · see output', 'show ok']]);
});
test(async () => {
  const p = await page();
  const ms = [];
  const real = p.run('setTimeout');
  p.run('(f) => { setTimeout = f; }')((f, t) => { ms.push(t); return real(() => {}, 0); });
  ['Saved', 'Reloaded · 3 files added, 1 removed · 2 wait for a reboot', 'x'.repeat(150)].forEach((m) => p.run('toast')(m, 'ok'));
  check('a message stays as long as it takes to read', ms, [2400, 4420, 8000]);
});
const NO_ENGINE = { rc: 1, err: 'nm: no NoMount engine in this kernel (errno 93)' };
test(async () => {
  let parked = true;
  const p = await page({ answers: [
    [/D=\/data\/adb\/nomount\/disabled/, () => (parked ? '1' : '0')], [/\$N\/probation/, () => (parked ? '00' : '11')],
    [/ guard rearm$/, () => { parked = false; return 'guard re-armed - reboot to re-enable the Suite.'; }],
    [/ guard suspects$/, 'none\tnothing\tx'], [/ vfs list$/, NO_ENGINE], [/nm' v /, NO_ENGINE], [/meta-nomount\/lkm \]/, 'lkm'],
  ] });
  check('parked by the guard', p.text('state'), 'Disabled');
  p.run('rearm')(p.btn()); await p.yes(); await p.no();
  const want = ['Reboot to finish', 'NoMount comes back on at the next boot. Reboot', false, true];
  const got = () => [p.text('state'), p.text('substate'), p.$('rebootwarn').hidden, /NoMount comes back on/.test(p.text('rebootwarn'))];
  check('re-armed, then Cancel: Status says to reboot', got(), want);
  await p.run('refreshAll')(); await p.idle();
  check('  also after Refresh', got(), want);
});
test(async () => {
  const p = await page({ answers: [[/ module takeover 'off'$/, 'ok'], [/\$N\/probation/, '11'], [/ vfs list$/, '']] });
  check('resumed with the engine built in: no advice to press Reload', [p.text('state'), /Reload/.test(p.text('substate'))], ['Reboot to finish', false]);
});
test(async () => {
  let park = 'next';
  const p = await page({ answers: [
    [/D=\/data\/adb\/nomount\/disabled/, () => park], [/\$N\/probation/, '11'], [/ guard resume$/, () => { park = '0'; return 'ok: resumed - reboot to serve again'; }],
    [/ vfs list$/, NO_ENGINE], [/nm' v /, NO_ENGINE], [/meta-nomount\/lkm \]/, 'lkm'],
  ] });
  const got = () => [p.text('state'), p.text('substate'), p.text('gstate'), p.$('rebootwarn').hidden];
  check('re-armed, then paused in the same boot: no promise to come back', got(),
    ['Paused', 'NoMount stays paused after a reboot. To bring it back, tap Resume first. Resume', 'Pauses at the next reboot', true]);
  p.run('resumeSuite')(p.btn()); await p.no();
  check('  resumed: it comes back, the banner too', got(),
    ['Reboot to finish', 'NoMount comes back on at the next boot. Reboot', 'Re-armed · reboot to finish', false]);
});
test(async () => {
  const p = await page({ answers: [[/ module takeover 'off'$/, 'ok']] });
  check('nothing waits for a reboot', p.$('rebootwarn').hidden, true);
  p.run('setTakeover')(p.btn(), 'off'); await p.yes(); await p.no();
  const got = () => [p.$('rebootwarn').hidden, /your module choice is saved/.test(p.text('rebootwarn'))];
  check('a saved choice, then Cancel: the banner stays', got(), [false, true]);
  await p.run('refreshAll')(); await p.idle();
  check('  also after Refresh', got(), [false, true]);
  const q = await page({ store: { nm_reboot_note: JSON.stringify({ boot: 'another-boot', why: ['module'] }) } });
  check('  not after the reboot', q.$('rebootwarn').hidden, true);
});
// What a report's list shows: the open findings, then the ids under "Accepted (N)".
function shown(p) {
  const [open, acc] = p.$('findlist').html.split('<details class="ndet" id="accepted"');
  const ids = (h) => [...(h || '').matchAll(/id="chk-([^"]+)"/g)].map((m) => m[1]);
  return [ids(open), ids(acc), Number(((acc || '').match(/Accepted \((\d+)\)/) || [])[1] || 0)];
}
test(async () => {
  // The engine's side: accepted ids leave `checks` for `accepted_rows`.
  const okd = new Set(), all = () => [row('zero-mount-posture', 'warn'), row('other', 'warn'), row('broken', 'fail')];
  const make = () => {
    const mine = (c) => c.verdict === 'warn' && okd.has(c.id);
    return report(all().filter((c) => !mine(c)), { accepted_rows: all().filter(mine) });
  };
  const p = await page({ report: make(), next: make, answers: [
    [/ accept '[^']+'$/, (c) => { okd.add(c.match(/accept '([^']+)'$/)[1]); return 'ok'; }],
    [/ accept --undo '[^']+'$/, (c) => { okd.delete(c.match(/--undo '([^']+)'$/)[1]); return 'ok'; }],
  ] });
  const offers = [...p.$('findlist').html.matchAll(/data-act="acceptRow" data-arg="([^"]+)"/g)].map((m) => m[1]);
  check('"This is fine for me" is on warnings only', offers, ['zero-mount-posture', 'other']);
  // A check that began before the tap ends after it, and does not know of it.
  const old = make();
  await p.run('acceptRow')(null, 'zero-mount-posture');
  check('  the row moves at once', [shown(p), p.text('hlTxt'), p.sent(/ accept 'zero-mount-posture'$/)],
    [[['broken', 'other'], ['zero-mount-posture'], 1], '2 findings worth reading · checked just now · re-checking…', 1]);
  p.run('(r) => { CHECK = takeReport(r); renderCheck(CHECK); }')(old);
  check('  a report from before the tap does not bring it back', shown(p)[1], ['zero-mount-posture']);
  await p.idle();
  check('  the new report agrees', [shown(p), p.report.accepted_rows.length], [[['broken', 'other'], ['zero-mount-posture'], 1], 1]);
  check('  what apps can see still counts it', p.run('checkById("zero-mount-posture").verdict'), 'warn');
  await p.run('acceptRow')(null, 'zero-mount-posture', true); await p.idle();
  check('Undo puts it back', [shown(p), p.sent(/ accept --undo 'zero-mount-posture'$/)], [[['broken', 'zero-mount-posture', 'other'], [], 0], 1]);
});
test(async () => {
  const p = await page({ report: report([row('a', 'pass')], { accepted_rows: [row('b', 'warn')] }) });
  check('nothing else open: the accepted list still shows', [shown(p), p.text('fsub'), p.text('fchip')],
    [[[], ['b'], 1], '1 check ran across plan and device. Nothing else to report.', '1 accepted']);
  const q = await page({ report: report([row('a', 'pass'), row('b', 'warn')]), answers: [[/ accept 'b'$/, { rc: 1, err: 'Error: no' }]] });
  check('a report without accepted rows', shown(q), [['b'], [], 0]);
  await q.run('acceptRow')(null, 'b'); await q.idle();
  check('  a refused accept moves nothing', [shown(q), q.text('toast')], [[['b'], [], 0], 'Failed: no']);
  const named = await page({ report: report([row('module-content-not-served-My_mod.2', 'warn')]) });
  check('  an id with a module name in it', /data-act="acceptRow" data-arg="module-content-not-served-My_mod\.2"/.test(named.$('findlist').html), true);
  await q.run('acceptRow')(null, "b'; id; '"); await q.run('acceptRow')(null, '--undo');
  check('  an odd id is never sent', q.sent(/ accept /), 1);
});
test(async () => {
  const live = [], names = { 'com.a.bank': 10201, 'com.b.shop': 10202, 'com.c.game': 10203 };
  const p = await page({ answers: [
    [/^pm list packages -3 -U/, Object.entries(names).map(([n, u]) => `package:${n} uid:${u}`).join('\n')],
    [/ uid block /, (c) => { const got = [...c.matchAll(/ uid block '([^']+)'/g)].map((m) => m[1]); live.push(...got);
      return got.map((n) => `ok: ${n} (uid ${names[n]}) hidden - persists across reboots`).join('\n'); }],
    [/ uid list$/, () => live.map((n) => `${n}\tuid ${names[n]} · live`).join('\n') || 'no blocked apps'],
  ] });
  const opt = (n) => { const o = p.btn({ 'data-nm': n }); const tick = p.btn(); o.querySelector = () => tick; o.tick = () => tick.textContent; return o; };
  const a = opt('com.a.bank'), b = opt('com.b.shop'), c = opt('com.c.game');
  let kept = 0;
  const down = (o) => p.run('ACTIONS.pkgPick')(o, { preventDefault() { kept++; } });
  [a, b, c, b].forEach(down);
  check('ticks in the app list', [a, b, c].map((o) => o.tick()), ['✓', '', '✓']);
  check('  it stays open for the next one', kept, 4);
  check('  the button says how many', p.text('uidHide'), 'Hide 2 selected');
  p.run('uidOp')('block', p.$('uidHide'));
  for (let i = 0; i < 100 && !p.open(); i++) await p.wait(20);
  check('  one command hides both', [p.sent(/ uid block /), live], [1, ['com.a.bank', 'com.c.game']]);
  check('  then one question', p.title(), '2 apps are hidden');
  await p.yes();
  check('  for both apps, and no other', [p.open(), p.asked.filter((x) => /am force-stop/.test(x)).map((x) => [...x.matchAll(/force-stop '([^']+)'/g)].map((m) => m[1]))], [false, [['com.a.bank', 'com.c.game']]]);
  check('  the ticks are gone', p.text('uidHide'), 'Hide from app');
  // A name typed by hand still works, also when it was typed before the ticks were hidden.
  down(b); p.$('uid').value = '*.duckdetector';
  p.run('uidOp')('block', p.$('uidHide')); await p.no();
  check('a pattern typed next to a tick is kept', [live.length, p.$('uid').value], [3, '*.duckdetector']);
  p.run('uidOp')('block', p.$('uidHide')); await p.idle();
  check('a typed pattern still works', p.sent(/ uid block '\*\.duckdetector'$/), 1);
});
// Hiding takes a moment; the app list can be opened again meanwhile.
async function hiding(line) {
  const p = await page({ answers: [
    [/^pm list packages -3 -U/, 'package:com.a.bank uid:10201\npackage:com.b.shop uid:10202'],
    [/ uid block /, (c) => ({ ms: 1500, out: [...c.matchAll(/ uid block '([^']+)'/g)].map((m) => line(m[1])).join('\n') })],
  ] });
  const rows = ['com.a.bank', 'com.b.shop'].map((n) => {
    const o = p.btn({ 'data-nm': n }), tick = p.btn();
    o.querySelector = () => tick;
    o.said = () => [tick.textContent, o.getAttribute('aria-selected'), o.set.has('on')];
    return o;
  });
  p.$('pkgdd').querySelectorAll = () => rows;
  return Object.assign(p, { rows, tick: (o) => p.run('ACTIONS.pkgPick')(o), go: () => p.run('ACTIONS.pkgGo')(), picks: () => p.run('[...PICKS].join()') });
}
const already = (n) => 'ok: ' + n + ' (uid 10201) already hidden - saved so it persists';
test(async () => {
  const p = await hiding(already);
  p.tick(p.rows[0]); p.go(); await p.wait(300);
  p.tick(p.rows[1]);
  check('ticked while others are being hidden: the button still says so', /Hiding\.\.\./.test(p.$('uidHide').html), true);
  p.go(); await p.idle();
  check('  a second tap meanwhile sends nothing', [p.sent(/ uid block /), p.picks()], [1, 'com.b.shop']);
  check('  and the button works again after it', [p.$('uidHide').disabled, p.text('uidHide')], [false, 'Hide 1 selected']);
  p.go(); await p.idle();
  check('  then the new tick can be hidden', [p.sent(/ uid block 'com\.b\.shop'$/), p.picks(), p.text('uidHide')], [1, '', 'Hide from app']);
  p.$('uid').value = 'com.a.bank'; p.run('uidOp')('block', p.$('uidHide')); await p.wait(300);
  p.tick(p.rows[1]); await p.idle();
  check('  ticked while a typed name is being hidden', [p.$('uidHide').disabled, p.text('uidHide')], [false, 'Hide 1 selected']);
});
test(async () => {
  const p = await hiding((n) => (n === 'com.a.bank' ? already(n) : 'x'));
  p.rows.forEach(p.tick); p.go(); await p.idle();
  check('an app list opened meanwhile drops the ticks of what was hidden, and only those', p.rows.map((o) => o.said()),
    [['', 'false', false], ['✓', 'true', true]]);
  p.tick(p.rows[0]);
  check('  the next tap ticks it again', [p.rows[0].said(), p.picks()], [['✓', 'true', true], 'com.b.shop,com.a.bank']);
});
test(async () => {
  const gone = (n) => 'ok: ' + n + ' saved - not installed now, will apply when it is';
  const said = (p) => [p.text('toast'), p.$('toast').className, p.picks(), p.title()];
  let p = await hiding(gone);
  p.tick(p.rows[0]); p.go(); await p.idle();
  check('an app removed while the page was open is saved, not failed', said(p), ['1 saved for when installed', 'show ok', '', null]);
  p = await hiding((n) => (n === 'com.a.bank' ? gone(n) : 'ok: ' + n + ' (uid 10202) hidden - persists across reboots'));
  p.rows.forEach(p.tick); p.go(); await p.idle();
  check('  next to one that is installed', said(p), ['1 app(s) hidden · 1 saved for when installed', 'show ok', '', 'com.b.shop is hidden']);
  p = await hiding((n) => (n === 'com.a.bank' ? gone(n) : 'x'));
  p.rows.forEach(p.tick); p.go(); await p.idle();
  check('  next to one that failed', said(p), ['0 hidden, 1 failed · 1 saved for when installed', 'show bad', 'com.b.shop', null]);
});
const WHY = { package: 'com.a.bank', installed: true, uid: 10201, on_list: true, hidden: true, paused: false, running: true,
  started_before_hiding: false, mounts_seen: 0, mount_sample: [], manager_umount: 'on', public_files: 0, engine_ok: true };
const NOT_OURS = 'NoMount does not hide the root manager app, Zygisk, changed properties or an unlocked bootloader, and it does not fix Play Integrity.';
test(async () => {
  let w = WHY;
  const p = await page({ answers: [[/ why 'com\.a\.bank' --json$/, () => JSONOF(w)], [/ uid list$/, 'com.a.bank\tuid 10201 · live\ncom.gone\tnot installed']] });
  check('the question is on the row of a hidden app', [...p.$('blocked').html.matchAll(/data-act="why" data-nmt="([^"]+)"/g)].map((m) => m[1]), ['com.a.bank']);
  const ask = async (more) => {
    w = Object.assign({}, WHY, more);
    p.run('whyOne')('com.a.bank', p.btn());
    for (let i = 0; i < 100 && !p.open(); i++) await p.wait(20);
    const got = [p.$('cfBody').kids.map((k) => k.textContent), p.$('cfYes').textContent];
    await p.no();
    return got;
  };
  check('nothing on its own side: still no all-clear', await ask({}), [['NoMount found nothing it can fix for this app.', NOT_OURS], 'Close']);
  check('open before it was hidden', await ask({ started_before_hiding: true }),
    [['It was open before you hid it, so it can remember what it saw. Restart it.', NOT_OURS], 'Restart app']);
  check('mounts, with Umount modules off', await ask({ mounts_seen: 2, mount_sample: ['/system/a', '/system/b'], manager_umount: 'off' }),
    [['It can see 2 module mounts: /system/a, /system/b.', 'Turn on Umount modules for it in your root manager, then restart it.', NOT_OURS], 'Close']);
  check('mounts, Umount modules not measured: no advice to turn it on', await ask({ mounts_seen: 2, manager_umount: null }),
    [['It can see 2 module mounts.', 'Not measured: whether Umount modules is on for it in your root manager.', NOT_OURS], 'Close']);
  check('what was not measured is said', await ask({ running: false, started_before_hiding: null, mounts_seen: null, manager_umount: null }),
    [['NoMount found nothing it can fix for this app.', 'Not measured: the mounts it can see. Open the app, then tap this again.',
      'Not measured: whether Umount modules is on for it in your root manager.', NOT_OURS], 'Close']);
  check('  also for a running app', await ask({ started_before_hiding: null, mounts_seen: null }),
    [['NoMount found nothing it can fix for this app.', 'Not measured: whether it was open before you hid it. Restart it to be sure.',
      'Not measured: the mounts it can see.', NOT_OURS], 'Restart app']);
  check('shown until reboot, and a file kept visible', await ask({ hidden: false, paused: true, public_files: 1 }),
    [['It is shown until reboot. Tap Hide again.', 'It sees 1 file that stays visible to hidden apps. See Always visible in Hiding.', NOT_OURS], 'Close']);
  check('engine down', (await ask({ hidden: false, engine_ok: false }))[0][0], 'NoMount’s engine is not running, so nothing is hidden. Open Status.');
  // As `nomount why` prints them: null for all it could not read.
  const none = { uid: null, on_list: null, hidden: null, running: null, started_before_hiding: null, mounts_seen: null, manager_umount: null, public_files: null };
  check('nothing could be measured: no line says no', await ask(none),
    [['NoMount found nothing it can fix for this app.', 'Not measured: whether it is hidden now.', 'Not measured: the mounts it can see.',
      'Not measured: whether Umount modules is on for it in your root manager.', 'Not measured: the files that stay visible to hidden apps.', NOT_OURS], 'Close']);
  check('  the app list could not be read', await ask(Object.assign({}, none, { installed: null })), [['Not measured: the list of installed apps could not be read. Try again.'], 'Close']);
  check('  not hidden, the list could not be read', (await ask({ hidden: false, on_list: null, started_before_hiding: null }))[0],
    ['It is not hidden now. Tap Reload on Status.', NOT_OURS]);
  check('  not hidden and not on the list: no restart', await ask({ hidden: false, on_list: false, started_before_hiding: null }),
    [['It is not on your hide list. Add it with Hide from app.', NOT_OURS], 'Close']);
  w = null;
  await p.run('whyOne')('com.a.bank', p.btn());
  check('no answer is an error', [p.open(), p.text('toast')], [false, 'Failed: no answer']);
});
test(async () => {
  const p = await page();
  const tab = () => (p.doc.querySelector('.tab.on') || {}).id;
  const go = async (t) => { p.run('showTab')(t, p.$('nb-' + t)); await p.wait(20); };
  const back = async () => { p.hist.back(); await p.wait(30); return [p.open(), tab(), p.hist.left]; };
  await go('hiding'); await go('rules');
  let said = 'none';
  p.run('confirmAction')('T', 'B', 'V').then((v) => { said = v; });
  await p.wait(30);
  check('Back closes the pop-up first', await back(), [false, 'tab-rules', false]);
  check('  as a no', said, false);
  check('  then goes to Status', await back(), [false, 'tab-status', false]);
  check('  then leaves', await back(), [false, 'tab-status', true]);
});
test(async () => {
  const p = await page();
  const tab = () => (p.doc.querySelector('.tab.on') || {}).id;
  p.run('showTab')('status', p.$('nb-status'));
  p.run('confirmAction')('T', 'B', 'V'); await p.yes();
  check('a pop-up that was answered leaves nothing to go back to', p.hist.at, 0);
  p.run('showTab')('hiding', p.$('nb-hiding'));
  p.$('pkgdd').set.add('show'); p.run('syncBack')(); await p.wait(30);
  p.hist.back(); await p.wait(30);
  check('Back closes the app list', [p.$('pkgdd').set.has('show'), tab(), p.hist.at], [false, 'tab-hiding', 1]);
  p.run('showTab')('status', p.$('nb-status')); await p.wait(30);
  check('Status by hand: the next Back leaves', p.hist.at, 0);
});
test(async () => {
  const p = await page({ noHistory: true });
  p.run('showTab')('hiding', p.$('nb-hiding')); await p.wait(30);
  check('a page without a history still works', p.doc.querySelector('.tab.on').id, 'tab-hiding');
});
test(async () => {
  let am = { out: 'Starting: Intent { act=android.intent.action.VIEW dat=https://github.com/... }' };
  const p = await page({ answers: [[/nm-report-\*\.zip/, 'nm-report-20261228-101500.zip'], [/ am start /, () => am]] });
  check('a saved report comes with a way to GitHub', /data-act="openIssue"/.test(p.$('reportbox').html), true);
  await p.run('openIssue')(p.btn());
  const cmd = p.asked.find((c) => / am start /.test(c)) || '';
  check('  it opens a new issue', [cmd.match(/-d '([^']+)'/)[1], p.text('toast')], ['https://github.com/Bouteillepleine/NoMount-Suite/issues/new?template=bug_report.md', '']);
  const lost = 'Could not open a browser. Go to github.com/Bouteillepleine/NoMount-Suite, then Issues.';
  am = { out: 'Starting: Intent { }\nError: Activity not started, unable to resolve Intent { }' };
  await p.run('openIssue')(p.btn());
  check('  no browser, exit 0: says where to go', p.text('toast'), lost);
  p.$('toast').textContent = ''; am = { rc: 1, err: 'x' };
  await p.run('openIssue')(p.btn());
  check('  am fails: the same', p.text('toast'), lost);
});
test(async () => {
  const down = async (word, more) => {
    const p = await page({ answers: (more || []).concat([[/ vfs list$/, NO_ENGINE], [/nm' v /, NO_ENGINE], [/meta-nomount\/lkm \]/, 'lkm'], [/\.lkm\.why/, word]]) });
    return [p.text('state'), p.text('substate')];
  };
  const builtin = await down('builtin');
  check('another NoMount in the kernel: no advice to build one in', [builtin[0], /CONFIG_NOMOUNT|with NoMount built in|nomount\.ko/.test(builtin[1]), /Use a kernel without it\./.test(builtin[1])],
    ['Another NoMount built in', false, true]);
  check('  also with a zip that has no engine module', (await down('builtin', [[/meta-nomount\/lkm \]/, 'lite']]))[0], 'Another NoMount built in');
  check('after a kernel change: reinstall the zip', /Reinstall the Suite zip, then reboot\./.test((await down('pruned'))[1]), true);
  check('a kernel newer than the Suite: update it', /Update the Suite, then reboot\./.test((await down('generation'))[1]), true);
  for (const word of ['', 'nomodule', 'refused', 'constructor']) {
    check('  "' + word + '": the text for any other reason', /put a nomount\.ko built for this kernel/.test((await down(word))[1]), true);
  }
});
test(async () => {
  const warn = async (more) => {
    const p = await page({ answers: [[/incident\.log/, 'log\nreason=no boot entry point ran: x\n' + more], [/mountpass\.ts/, '1'], [/D=\/data\/adb\/nomount\/disabled; \[/, '0']] });
    return p.$('incwarn').html;
  };
  const folk = await warn('cause=folk\nfolk_mount=builtin');
  check('FinaSU set to mount without NoMount', [/Folk Mount setting is Built-in \(Magic Mount\)\. Set it to Automatic, then reboot\./.test(folk), /update it/.test(folk)], [true, false]);
  check('  a mode it does not know', /setting is not Automatic\./.test(await warn('cause=folk\nfolk_mount=<b>x')), true);
  check('  FinaSU serving in our place', /FinaSU serves your modules itself/.test(await warn('cause=engine\nfolk_mount=nomount')), true);
  check('the slot is ours, the script did not run', /did not run NoMount’s mount script/.test(await warn('cause=script')), true);
  check('any other manager keeps its text', /no metamodule support: update it/.test(await warn('cause=support')), true);
});

(async () => {
  const only = process.env.ONLY ? TESTS.slice(Number(process.env.ONLY), Number(process.env.ONLY) + 1) : TESTS;
  for (const t of only) {
    clock.due = [];
    try { await t(); } catch (e) { bad++; console.log('FAIL ' + ((e && e.stack) || e)); }
    if (FAULTS.length) { bad++; console.log('FAIL the page threw: ' + FAULTS.splice(0).join('\n')); }
  }
  console.log(bad ? '\n' + bad + ' failed' : '\nall passed');
  process.exit(bad ? 1 : 0);
})();
