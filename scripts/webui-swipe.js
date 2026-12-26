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
function page(tab) {
  const on = {}, went = [];
  const el = new Proxy(function () {}, { get: (_t, p) => (p === Symbol.toPrimitive ? () => '' : el), set: () => true, apply: () => el });
  const s = { sel: true, dialog: true, list: false };
  const navb = TABS.map((t) => ({ getAttribute: () => t, classList: { contains: () => t === tab } }));
  const body = node('body', null);
  const doc = { body, documentElement: el, querySelector: () => el, querySelectorAll: (q) => (q === '.navb' ? navb : []), createElement: () => el,
    addEventListener: (e, f, o) => (on[e] = on[e] || []).push([f, o]) };
  const ids = { confirm: { get hidden() { return s.dialog; } }, pkgdd: { classList: { contains: () => s.list } } };
  doc.getElementById = (i) => ids[i] || el;
  const w = { innerWidth: 400, addEventListener() {}, getSelection: () => ({ isCollapsed: s.sel }) };
  const box = { window: w, document: doc, $: doc.getElementById, console, setTimeout() {}, clearTimeout() {}, localStorage: el, sessionStorage: el, navigator: {},
    getComputedStyle: (e) => ({ overflowX: e.overflowX }), matchMedia: () => el, requestAnimationFrame() {} };
  vm.createContext(box);
  vm.runInContext(src, box);
  box.showTab = (t) => went.push(t);
  const fire = (e, ev) => (on[e] || []).forEach(([f]) => f(ev));
  const at = ([x, y]) => ({ clientX: x, clientY: y });
  const start = (a, target, n = 1) => fire('touchstart', { touches: Array(n).fill(at(a)), target: target || node('div', body) });
  const end = (b) => fire('touchend', { changedTouches: [at(b)], touches: [] });
  const click = (target) => { let stopped = false; fire('click', { target, isTrusted: true, preventDefault() {}, stopImmediatePropagation() { stopped = true; } }); return stopped; };
  return { s, went, body, start, end, click, fire, on, swipe(a, b, t) { start(a, t); end(b); return went.splice(0); } };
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

console.log(bad ? '\n' + bad + ' failed' : '\nall passed');
process.exit(bad ? 1 : 0);
