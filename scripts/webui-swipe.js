#!/usr/bin/env node
// Which tab the page takes as the one in view while the phone scrolls the row of tabs.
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
const TABS = ['status', 'hiding', 'rules', 'diag'], WIDE = 400;
function node(id, o) {
  const c = new Set(), on = {}, attrs = {};
  return Object.assign({ id, c, on, attrs, style: {}, hidden: true, went: [],
    classList: { add: (x) => c.add(x), remove: (x) => c.delete(x), contains: (x) => c.has(x), toggle: (x, y) => (y ? c.add(x) : c.delete(x)) },
    setAttribute(k, v) { attrs[k] = v; }, getAttribute: (k) => attrs[k], blur() {},
    addEventListener: (e, f, opt) => { on[e] = [f, opt]; }, scrollTo(o2) { this.went.push(o2); } }, o);
}
function page(calm) {
  const panes = TABS.map((t, i) => node('tab-' + t, { offsetLeft: i * WIDE }));
  const navb = TABS.map((t) => node('nb-' + t, { offsetWidth: 80, offsetHeight: 50, offsetLeft: 0 }));
  navb.forEach((b, i) => { b.attrs['data-arg'] = TABS[i]; });
  panes[0].c.add('on'); navb[0].c.add('on');
  const pager = node('pager', { clientWidth: WIDE, scrollLeft: 0 }), copies = [node(), node(), node()];
  const ids = Object.fromEntries([...panes, ...navb, pager, node('edge'), node('notices', { innerHTML: '' }), node('confirm'), node('pkgdd'), node('navpill')].map((x) => [x.id, x]));
  const root = node(), timers = [], pushed = [], seen = [], store = {}, won = {};
  const all = { '.tab': panes, '.navb': navb, '.notices:not(#notices)': copies };
  const doc = { documentElement: root, getElementById: (i) => ids[i] || null, addEventListener() {},
    querySelectorAll: (q) => all[q] || [], querySelector: (q) => (q === '.tab.on' ? panes : navb).find((x) => x.c.has('on')) || null };
  const w = { innerWidth: WIDE, innerHeight: 800, addEventListener: (e, f) => { won[e] = f; }, matchMedia: (q) => ({ matches: /reduced/.test(q) && !!calm }),
    history: { pushState: (s) => pushed.push(s), go() {} }, MutationObserver: function (f) { this.observe = () => seen.push(f); } };
  const box = vm.createContext({ window: w, document: doc, $: doc.getElementById, console, history: w.history, navigator: {}, MutationObserver: w.MutationObserver,
    localStorage: { getItem() {}, setItem() {} }, sessionStorage: { setItem: (k, v) => { store[k] = v; } },
    setTimeout: (f, ms) => (ms ? timers.push(f) : (f(), 0)), clearTimeout: (n) => { delete timers[n - 1]; }, requestAnimationFrame() {} });
  vm.runInContext(src, box);
  const fire = (e, ev) => pager.on[e][0](ev);
  const p = { ids, pager, panes, store, copies, pushed, w, run: (c) => vm.runInContext(c, box),
    down: (y) => fire('touchstart', { touches: [{ clientY: y }] }), up: () => fire('touchend', { touches: [] }), over: (n) => fire('touchend', { touches: Array(n) }),
    to(...at) { at.forEach((x) => { pager.scrollLeft = x * WIDE; fire('scroll'); }); return p.lit(); },
    rest: () => { timers.forEach((f, i) => { delete timers[i]; f(); }); return p.lit(); },
    lit: () => { const n = navb.filter((b) => b.c.has('on')), t = panes.filter((b) => b.c.has('on')); return n.length === 1 && t.length === 1 && 'tab-' + n[0].attrs['data-arg'] === t[0].id ? n[0].attrs['data-arg'] : 'mixed'; },
    live: () => panes.filter((x) => !x.inert).map((x) => x.id.slice(4)), arrow: () => [ids.edge.c.has('on'), ids.edge.style.transform.replace(/-?\d+\.\d+/g, (n) => String(+(+n).toFixed(2)))], turn: () => won.resize(), notice: () => seen.forEach((f) => f()) };
  return p;
}

let p = page();
p.down(300);
check('pulled a little: still the first tab', p.to(.1, .3), 'status');
check('  with the arrow at the right edge, not all of it', p.arrow(), [true, 'translate(400px, 300px) scaleX(-0.7)']);
check('past the middle: the next one is lit', p.to(.6), 'hiding');
check('  and the arrow is out in full', p.arrow(), [true, 'translate(400px, 300px) scaleX(-1)']);
check('  back before it: the first again', p.to(.4), 'status');
p.to(.6); p.up(); check('letting go puts the arrow away', p.arrow()[0], false);
p.to(.9, 1); check('  and it stays away while the row settles', p.arrow()[0], false);
check('at rest: only that tab takes focus', [p.rest(), p.live()], ['hiding', ['hiding']]);
check('  and the next visit opens it', p.store.nm_tab, 'hiding');
check('  and Back has a step to take', p.pushed.length, 1);
p.down(20); p.to(.8);
check('to the right: the arrow at the left edge, kept on the screen', p.arrow(), [true, 'translate(0px, 85px) scaleX(0.55)']);
p.over(1); p.to(.7); check('one of two fingers lifted: still held', p.arrow()[0], true);
p.up(); p.to(1); check('let go too early: the same tab', p.rest(), 'hiding');
p.down(300); p.to(1.4); p.rest(); check('held still between two tabs: nothing settles', [p.live(), p.arrow()[0]], [['hiding'], true]);
p.up(); p.to(2); p.rest(); check('a fast swipe settles on the tab it lands on', [p.lit(), p.live()], ['rules', ['rules']]);

const last = (n) => n.went[n.went.length - 1];
p.run('showTab("status", $("nb-status"), true)');
check('a tap slides there', last(p.pager), { left: 0, behavior: 'smooth' });
check('  and marks only that tab, not those it passes', [p.lit(), p.to(1.5), p.to(1), p.to(.5), p.live()], ['status', 'status', 'status', 'status', ['status']]);
check('  without an arrow', p.arrow()[0], false);
p.to(0); p.rest();
p.run('showTab("diag", $("nb-diag"))'); check('what opens a tab for something in it does not slide', last(p.pager), { left: 1200, behavior: 'instant' });
check('  and it can take focus at once', p.live(), ['diag']);
check('no tab was sent to its top so far', p.panes.map((x) => x.went.length), [0, 0, 0, 0]);
p.run('showTab("diag", $("nb-diag"), true)'); check('the tab in view again goes to its top', last(p.panes[3]), { top: 0, behavior: 'smooth' });
p.down(300); p.to(2.4); p.up(); p.to(2); p.run('showTab("status", $("nb-status"), true)'); check('a tap right after a swipe: that tab stays lit', [p.rest(), p.live()], ['status', ['status']]);
p.run('showTab("diag", $("nb-diag"))');
p.to(3); p.to(2); check('moved without a finger: taken at rest', [p.lit(), p.rest()], ['diag', 'rules']);
p.run('showTab("status", $("nb-status"), true)'); p.to(1.6); p.down(300); check('caught on the way: the tab most in view', p.to(1.55), 'rules');
p.up(); p.to(2); p.rest(); p.turn(); check('turned sideways: still on that tab', last(p.pager), { left: 800, behavior: 'instant' });
p.down(300); const n0 = p.pager.went.length; p.turn(); check('  but not pulled from under a finger', p.pager.went.length, n0); p.up();
const calm = page(true);
calm.run('showTab("rules", $("nb-rules"), true)'); check('no slide when Android reduces motion', last(calm.pager), { left: 800, behavior: 'instant' });
calm.run('showTab("rules", $("nb-rules"), true)'); check('  nor on the way to the top', last(calm.panes[2]), { top: 0, behavior: 'instant' });
check('touches never hold up the scrolling', ['scroll', 'touchstart', 'touchend', 'touchcancel'].every((e) => p.pager.on[e][1].passive), true);

p.ids.notices.innerHTML = '<div class="banner" id="incwarn">Parked</div>'; p.notice();
check('every tab shows the notices, each id once', p.copies.map((c) => c.innerHTML), Array(3).fill('<div class="banner" data-of="incwarn">Parked</div>'));

console.log(bad ? '\n' + bad + ' failed' : '\nall passed');
process.exit(bad ? 1 : 0);
