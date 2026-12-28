#!/usr/bin/env node
// App names and icons from a manager that knows neither until long after the page has opened.
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const JS = path.join(process.argv[2] || path.join(__dirname, '..'), 'module', 'webroot', 'js');
const src = ['00-core.js', '50-apps.js'].map((f) => fs.readFileSync(path.join(JS, f), 'utf8')).join('\n;');
let bad = 0;
process.on('beforeExit', () => { console.log('FAIL a test never finished'); process.exit(1); });
function check(what, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) bad++;
  console.log((ok ? 'ok   ' : 'FAIL ') + what + (ok ? '' : ': got ' + JSON.stringify(got) + ', want ' + JSON.stringify(want)));
}

const PKGS = ['com.a.one', 'com.b.two', 'com.c.noicon'];
function page(readyAt, opt = {}) {
  let now = 0, id = 0;
  const timers = new Map(), on = {}, ids = { pkgdd: { addEventListener() {}, classList: { contains: () => !!opt.list }, querySelector: () => (opt.list === 'rows' ? {} : null) } }, filtered = [], asked = [], icons = [], redrawn = [];
  const el = new Proxy(function () {}, { get: (_t, p) => (p === Symbol.toPrimitive ? () => '' : p === 'length' ? 0 : p === Symbol.iterator ? function* () {} : el), set: () => true, apply: () => el });
  const ready = () => now >= readyAt;
  const rows = PKGS.map((pkg) => {
    const name = { innerHTML: pkg };
    const row = { name, img: null, attr: { 'aria-label': pkg }, querySelector: () => name,
      hasAttribute: (a) => a in row.attr, setAttribute: (a, v) => { row.attr[a] = v; } };
    row.box = { parentElement: row, getAttribute: () => pkg, replaceChildren: (i) => { row.img = i; } };
    return row;
  });
  const boxes = (sel) => (/^\.ai/.test(sel) ? rows.filter((r) => !/:empty/.test(sel) || !r.img).map((r) => r.box) : []);
  const later = (f, ms) => { timers.set(++id, { f, at: now + (ms || 0) }); return id; };
  const doc = { hidden: false, getElementById: (i) => (i === 'nonames' ? (ids[i] = ids[i] || { hidden: true }) : ids[i] || el),
    querySelector: () => el, querySelectorAll: boxes, addEventListener: (e, f) => (on[e] = on[e] || []).push(f),
    documentElement: el, body: el, createElement: () => el };
  const w = { ksu: { exec() {}, getPackagesInfo(j) {
    asked.push(now);
    return JSON.stringify(ready() ? JSON.parse(j).map((p) => ({ packageName: p, appLabel: opt.plain ? p : 'Name of ' + p })) : []);
  } } };
  if (opt.old) delete w.ksu.getPackagesInfo;
  const box = { window: w, document: doc, console, TextDecoder, atob, Uint8Array, localStorage: el, sessionStorage: el, navigator: {},
    setTimeout: later, clearTimeout: (i) => timers.delete(i),
    IntersectionObserver: function (cb) { this.unobserve = () => {}; this.observe = (t) => cb([{ isIntersecting: true, target: t }]); },
    Image: function () {
      const h = {};
      this.addEventListener = (e, f) => { h[e] = f; };
      Object.defineProperty(this, 'src', { set: (u) => {
        const pkg = u.slice('ksu://icon/'.length), fine = ready() && !/noicon/.test(pkg);
        icons.push(pkg);
        later(() => h[fine ? 'load' : 'error'](), opt.iconMs || 5);
      } });
    } };
  vm.createContext(box);
  vm.runInContext(src + '\n;window.__p = { loadLabels, watchIcons, refreshBlocked };', box);
  // A redraw is what must not happen while a list is open.
  box.refreshBlocked = () => redrawn.push(now);
  box.pkgFilter = () => filtered.push(now);
  const run = (to) => {
    for (;;) {
      const [i, t] = [...timers].filter((x) => x[1].at <= to).sort((a, b) => a[1].at - b[1].at)[0] || [];
      if (!t) break;
      timers.delete(i); now = t.at; t.f();
    }
    now = to;
  };
  const show = (v) => { doc.hidden = !v; (on.visibilitychange || []).forEach((f) => f()); };
  const list = async (out) => {
    box.nm = async () => ({ errno: 0, stdout: out, stderr: '' });
    // Only the names it asks for matter here: painting the rows needs the other files.
    try { await w.__p.refreshBlocked(); } catch (e) { if (!/is not defined/.test(e)) throw e; }
  };
  return { list, filtered, run, show, asked, icons, rows, redrawn, hint: () => !(ids.nonames || { hidden: true }).hidden,
    open() { w.__p.watchIcons(doc); w.__p.loadLabels(PKGS); },
    state: () => rows.map((r) => [/^Name of /.test(r.name.innerHTML), !!r.img]) };
}
const NONE = [[false, false], [false, false], [false, false]];
const ALL = [[true, true], [true, true], [true, false]];

(async () => {
let p = page(40000);
p.open(); p.run(39000);
check('nothing is known yet', p.state(), NONE);
p.run(50000);
check('known after 40 s: names and icons are filled in', p.state(), ALL);
check('  the lists are not drawn again', p.redrawn, []);
check('  the name for a screen reader too', p.rows[0].attr['aria-label'], 'Name of com.a.one com.a.one');
check('  an app without an icon is asked for twice, not more', p.icons.filter((x) => /noicon/.test(x)).length, 2);
check('  asked less and less often', p.asked.length <= 16, true);
let n = p.asked.length;
p.run(600000);
check('  and no more once the names are there', p.asked.length, n);

p = page(0);
p.open(); p.run(1000);
check('known at once', [p.state(), p.asked.length <= 2], [ALL, true]);

p = page(3000, { iconMs: 4000 });
p.open(); p.run(20000);
check('icon errors that come after the names', p.state(), ALL);

p = page(Infinity);
p.open(); p.run(100000);
check('never known: no hint while still asking', p.hint(), false);
p.run(130000);
n = p.asked.length;
check('  then a hint', p.hint(), true);
p.run(900000);
check('  and no more asking', [p.asked.length, n <= 31], [n, true]);
p.show(false); p.show(true); p.run(905000);
check('  asked again when the page comes back', p.asked.length > n, true);

p = page(40000);
p.open(); p.run(2000); p.show(false);
n = p.asked.length;
p.run(60000);
check('not asked while the page is hidden', p.asked.length, n);
p.show(true); p.run(61000);
check('  filled in when it comes back', p.state(), ALL);

p = page(0, { old: true });
p.open(); p.run(300000);
check('a manager without names: icons as before, no hint', [p.state().map((s) => s[1]), p.hint()], [[true, true, false], false]);

p = page(Infinity);
await p.list('com.gone.one\tnot installed\ncom.gone.two\tnot installed\n');
p.run(300000);
check('only apps that are not installed: never asked, no hint', [p.asked.length, p.hint()], [0, false]);
p = page(Infinity);
await p.list('com.gone.one\tnot installed\ncom.a.one\tuid 10200 \u00b7 live\n');
p.run(300000);
check('  one that is installed: hint', p.hint(), true);

p = page(0, { plain: true });
p.open(); p.run(300000);
check('an app whose name is its package name: no more asking, no hint', [p.asked.length <= 2, p.hint()], [true, false]);

for (const [list, want] of [['empty', 1], ['rows', 0], [undefined, 0]]) {
  p = page(2000, { list });
  p.open(); p.run(20000);
  check('app list ' + (list ? 'open, ' + (list === 'rows' ? 'with rows: left alone' : 'nothing found: searched again') : 'closed: left alone'), p.filtered.length, want);
}

console.log(bad ? '\n' + bad + ' failed' : '\nall passed');
process.exit(bad ? 1 : 0);
})();
