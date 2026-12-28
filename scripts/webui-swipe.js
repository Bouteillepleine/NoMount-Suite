#!/usr/bin/env node
// Which touches change the tab.
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const src = fs.readFileSync(path.join(__dirname, '..', 'module', 'webroot', 'js', '20-chrome.js'), 'utf8');
let bad = 0;
function check(what, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) bad++;
  console.log((ok ? 'ok   ' : 'FAIL ') + what + (ok ? '' : ': got ' + JSON.stringify(got) + ', want ' + JSON.stringify(want)));
}
const TABS = ['status', 'hiding', 'rules', 'diag'];
function node(tag, parent, o = {}) {
  return { tag, parentElement: parent, scrollWidth: 100, clientWidth: 100, overflowX: 'visible', ...o,
    closest(sel) { for (let e = this; e; e = e.parentElement) if (sel.split(', ').includes(e.tag)) return e; return null; },
    contains(x) { for (let e = x; e; e = e.parentElement) if (e === this) return true; return false; } };
}
function page(tab, motion) {
  const on = {}, went = [], ends = [], tops = [];
  const el = new Proxy(function () {}, { get: (_t, p) => (p === Symbol.toPrimitive ? () => '' : el), set: () => true, apply: () => el });
  const s = { sel: true, dialog: true, list: false };
  const panes = Object.fromEntries(TABS.map((t) => { const c = new Set(t === tab ? ['on'] : []);
    return ['tab-' + t, { id: 'tab-' + t, c, offsetWidth: 380, offsetHeight: 900, getBoundingClientRect: () => ({ top: 80, left: 10, width: 380 }),
      style: { setProperty() {} }, removeAttribute() { this.style = { setProperty() {} }; }, animate: () => ({ cancel: () => ends.push(t) }),
      classList: { add: (...x) => x.forEach((y) => c.add(y)), remove: (...x) => x.forEach((y) => c.delete(y)), contains: (x) => c.has(x) } }]; }));
  const box4 = (o) => ({ getBoundingClientRect: () => o, animate() {} }), timers = [];
  const navb = TABS.map((t) => ({ getAttribute: () => t, setAttribute() {}, classList: { contains: () => t === tab, add() {}, remove() {} } }));
  const body = node('body', null, { animate() {} });
  const doc = { body, documentElement: el, querySelector: (q) => (!motion ? el : q === '.tab.on' ? panes['tab-' + tab] : q === 'header' ? box4({ bottom: 80 }) : q === '.nav' ? box4({ top: 700 }) : el), querySelectorAll: (q) => (q === '.navb' ? navb : []), createElement: () => el,
    addEventListener: (e, f, o) => (on[e] = on[e] || []).push([f, o]) };
  const ids = { confirm: { get hidden() { return s.dialog; } }, pkgdd: { classList: { contains: () => s.list } } };
  if (motion) navb.forEach((b, i) => { ids['nb-' + TABS[i]] = b; });
  doc.getElementById = (i) => ids[i] || (motion && panes[i]) || el;
  const w = { innerWidth: 400, innerHeight: 800, scrollY: 0, scrollTo: (o) => tops.push(o.top), addEventListener() {}, matchMedia: motion && (() => ({ matches: motion === 'reduced' })), getSelection: () => ({ isCollapsed: s.sel }) };
  const box = { window: w, document: doc, $: doc.getElementById, console, setTimeout: (f) => timers.push(f), clearTimeout() {}, localStorage: el, sessionStorage: el, navigator: {},
    getComputedStyle: (e) => ({ overflowX: e.overflowX }), matchMedia: () => el, requestAnimationFrame() {} };
  vm.createContext(box);
  vm.runInContext(src, box);
  const show = box.showTab, back = box.winBack;
  box.showTab = (t) => went.push(t);
  const fire = (e, ev) => (on[e] || []).forEach(([f]) => f(ev));
  const at = ([x, y]) => ({ clientX: x, clientY: y });
  const start = (a, target, n = 1) => fire('touchstart', { touches: Array(n).fill(at(a)), target: target || node('div', body) });
  const end = (b) => fire('touchend', { changedTouches: [at(b)], touches: [] });
  const click = (target) => { let stopped = false; fire('click', { target, isTrusted: true, preventDefault() {}, stopImmediatePropagation() { stopped = true; } }); return stopped; };
  const wins = () => TABS.filter((t) => panes['tab-' + t].c.has('win'));
  const later = () => timers.splice(0).forEach((f) => f());
  return { run: (c) => vm.runInContext(c, box), show, back, ends, tops, panes, wins, later, s, went, body, start, end, click, fire, on, swipe(a, b, t) { start(a, t); end(b); return went.splice(0); } };
}
const L = [[300, 400], [180, 410]], R = [[100, 400], [220, 390]];

let p = page('hiding');
check('left: the next tab', p.swipe(...L), ['rules']);
check('right: the previous tab', p.swipe(...R), ['status']);
check('no wrap at the last tab', page('diag').swipe(...L), []);
check('no wrap at the first tab', page('status').swipe(...R), []);
check('too short', p.swipe([300, 400], [245, 400]), []);
check('diagonal', p.swipe([300, 400], [200, 460]), []);
check('scrolling up', p.swipe([300, 600], [290, 200]), []);
check('from the left edge', p.swipe([12, 400], [200, 400]), []);
check('from the right edge', p.swipe([390, 400], [200, 400]), []);
for (const t of ['input', 'select', 'textarea', '.pkgdd', '.nav']) {
  check('starting in ' + t, p.swipe(...L, node('span', node(t, p.body))), []);
}
check('starting in what scrolls sideways', p.swipe(...L, node('span', node('div', p.body, { scrollWidth: 300, overflowX: 'auto' }))), []);
check('starting in what only scrolls down', p.swipe(...L, node('span', node('div', p.body, { overflowX: 'auto' }))), ['rules']);
p.s.dialog = false; check('with a dialog open', p.swipe(...L), []); p.s.dialog = true;
p.s.list = true; check('with the app list open', p.swipe(...L), []); p.s.list = false;
p.s.sel = false; check('with text selected', p.swipe(...L), []); p.s.sel = true;
p.start(L[0]); p.s.sel = false; p.end(L[1]); check('that selects text', p.went.splice(0), []); p.s.sel = true;
p.start(L[0]); p.start(L[0], null, 2); p.end(L[1]); p.end(L[1]); check('two fingers', p.went.splice(0), []);
p.start(L[0]); p.fire('touchcancel', {}); p.end(L[1]); check('taken over by the system', p.went.splice(0), []);
const move = (...pts) => pts.forEach(([x, y]) => p.fire('touchmove', { touches: [{ clientX: x, clientY: y }] }));
p.start([300, 400]); move([300, 350], [290, 200], [260, 380]); p.end([230, 400]); check('scrolling up and down that ends to the side', p.went.splice(0), []);
p.start([300, 400]); move([280, 405], [240, 412], [200, 415]); p.end([180, 415]); check('a swipe that drifts a little', p.went.splice(0), ['rules']);
const b = node('button', p.body);
p.swipe(...L, b);
check('the button it started on is not pressed', p.click(b), true);
check('  the next tap on it is', p.click(b), false);
p.swipe(...L, b);
check('  a tap elsewhere is', p.click(node('button', p.body)), false);
p.swipe([300, 400], [298, 400], b);
check('a plain tap presses it', p.click(b), false);
check('touch listeners are passive', ['touchstart', 'touchmove', 'touchend', 'touchcancel'].every((e) => p.on[e].every(([, o]) => o && o.passive)), true);

// The small window. The tab in it is the one on show, the other the one it opens.
const drag = (q, ...pts) => { q.start(pts[0]); pts.slice(1).forEach(([x, y]) => q.fire('touchmove', { touches: [{ clientX: x, clientY: y }] })); return q.wins(); };
p = page('hiding', 'on');
check('a drag makes two windows', drag(p, [300, 400], [280, 402], [200, 405]), ['hiding', 'rules']);
check('  that follow the finger', p.panes['tab-hiding'].style.transform, 'translateX(-88px) scale(0.912)');
p.end([200, 405]); check('  and open the next tab', p.went.splice(0), ['rules']);
p.later(); check('  then nothing of them is left', [p.wins(), p.panes['tab-hiding'].style.transform], [[], undefined]);
check('turning around shows the other tab', drag(p, [200, 400], [150, 400], [260, 400]), ['status', 'hiding']);
p.end([260, 400]); check('  and opens it', p.went.splice(0), ['status']); p.later();
drag(p, [300, 400], [200, 400], [280, 400]); p.end([280, 400]); p.later();
check('let go near the start: the same tab', [p.went.splice(0), p.wins()], [[], []]);
drag(p, [300, 400], [250, 402], [240, 480]); p.later(); check('scrolling after all closes it', p.wins(), []); p.end([240, 480]);
drag(p, [300, 400], [200, 400]); p.fire('touchcancel', {}); p.later(); check('so does the system taking over', [p.went.splice(0), p.wins()], [[], []]);
check('a small move makes none', drag(p, [300, 400], [292, 400]), []); p.end([292, 400]);
p.run('TAB_Y["tab-rules"] = 500'); p.tops.length = 0;
drag(p, [300, 400], [200, 400]); p.end([200, 400]);
check('the next tab opens where it was left', p.tops, [500]);
p.show('diag', null); check('a tab opened meanwhile takes the windows away', p.wins(), []); p.went.length = 0;
p.back(); check('Back uses the windows too', [p.wins(), p.went.splice(0)], [['status', 'hiding'], ['status']]);
p.start([200, 400]); check('  and a new touch ends its animations', [p.wins(), p.ends], [[], ['hiding', 'status']]);
const first = page('status', 'on');
check('past the first tab: one window', drag(first, [100, 400], [200, 400]), ['status']);
first.end([200, 400]); first.later(); check('  and no other tab', [first.went.splice(0), first.wins()], [[], []]);
const calm = page('hiding', 'reduced');
check('none when Android reduces motion', drag(calm, [300, 400], [200, 400]), []);
calm.end([180, 400]); check('  the swipe still works', calm.went.splice(0), ['rules']);

console.log(bad ? '\n' + bad + ' failed' : '\nall passed');
process.exit(bad ? 1 : 0);
