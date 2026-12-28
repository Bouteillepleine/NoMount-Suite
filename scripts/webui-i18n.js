// zh-CN coverage for the WebUI, from the files alone: no browser, no device, same answer every run.
//
//   node scripts/webui-i18n.js [repo-root]
//
// Checks three things against js/05-i18n.js's own tr()/trHtml():
//  1. every text node and title/placeholder/aria-label in index.html, walked with the page's own
//     SKIP list and its whole-element rule for elements whose children are all inline tags;
//  2. every string the js/ parts hand to the screen as a plain literal (toast, busy, confirm,
//     textContent, addAction, the posture card's say(), and the closed word tables);
//  3. SAMPLES below: strings the page builds from a template, one instance of each;
//  4. every finding, fix button and absorb line, read from src/*.rs by webui-findings.js.
// A string fails when tr() leaves it untranslated and it still has an English word that is not
// an identifier (a package, path, version, all-caps code, or a name in ALLOW).
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = process.argv[2] || path.join(__dirname, '..');
const WEBROOT = path.join(ROOT, 'module', 'webroot');
const read = (rel) => fs.readFileSync(path.join(WEBROOT, rel), 'utf8');

const ctx = vm.createContext({
  console,
  document: { getElementById: () => null, documentElement: {}, body: {} },
  localStorage: { getItem: () => 'en', setItem() {} },
  navigator: { language: 'en' },
  location: {},
  MutationObserver: function () {},
});
new vm.Script(read('js/05-i18n.js'), { filename: 'js/05-i18n.js' }).runInContext(ctx);
const I = new vm.Script('({ tr, trHtml, SKIP, INLINE, ATTRS })').runInContext(ctx);

const ALLOW = new Set([
  'NoMount', 'Suite', 'KernelSU', 'APatch', 'SELinux', 'Prism', 'su', 'sucompat', 'uid', 'netlink',
  'nm', 'nomount', 'zygote', 'zygisk', 'dmesg', 'boot', 'log', 'GitHub',
  'v', 'dev', 'English', 'OnePlus', 'Android', 'App-zygote',
]);
const words = (s) => (String(s).match(/[A-Za-z][A-Za-z'’]*(?:[._\/*0-9-][A-Za-z0-9'’._\/*-]*)?/g) || []);
function isIdent(w) {
  return ALLOW.has(w) || /[._\/*0-9]/.test(w) || /^[A-Z]{2,}[a-z]?$/.test(w);
}
const english = (s) => words(s).some((w) => !isIdent(w));
function untranslated(s) {
  const k = String(s).replace(/\s+/g, ' ').trim();
  if (!english(k)) return false;
  const out = I.tr(k);
  if (out === null) return true;
  // tr() takes a " · " string when any one part translates, so hold each part to it then.
  const parts = k.split(' · ');
  const viaParts = parts.length > 1 && out === parts.map((p) => I.tr(p) || p).join(' · ');
  return viaParts && parts.some((p) => I.tr(p) === null && english(p));
}

const misses = [];
const miss = (where, s) => misses.push(where + ': ' + String(s).replace(/\s+/g, ' ').trim());

// ---- 1. index.html ------------------------------------------------------------------------
const VOID = new Set(['meta', 'link', 'input', 'br', 'img', 'hr', 'path', 'circle', 'rect', 'stop']);
function parse(html) {
  html = html.replace(/<!--[\s\S]*?-->/g, '');
  const root = { tag: '#root', attrs: {}, kids: [], start: 0 };
  const stack = [root];
  const re = /<(\/?)([a-zA-Z][a-zA-Z0-9]*)((?:\s+[^\s=>\/]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?)*)\s*(\/?)>/g;
  let last = 0, m;
  while ((m = re.exec(html))) {
    const top = stack[stack.length - 1];
    if (m.index > last) top.kids.push({ text: html.slice(last, m.index) });
    last = re.lastIndex;
    const tag = m[2].toLowerCase();
    if (m[1]) {
      for (let i = stack.length - 1; i > 0; i--) {
        if (stack[i].tag === tag) {
          stack[i].inner = html.slice(stack[i].innerStart, m.index);
          stack.length = i;
          break;
        }
      }
      continue;
    }
    const attrs = {};
    m[3].replace(/([^\s=>\/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g, (x, k, a, b, c) => {
      attrs[k.toLowerCase()] = a !== undefined ? a : b !== undefined ? b : c !== undefined ? c : '';
    });
    const el = { tag, attrs, kids: [], innerStart: last };
    top.kids.push(el);
    if (!VOID.has(tag) && !m[4]) {
      if (tag === 'script' || tag === 'style') {
        const end = html.indexOf('</' + tag, last);
        el.inner = html.slice(last, end);
        last = re.lastIndex = html.indexOf('>', end) + 1;
      } else {
        stack.push(el);
      }
    }
  }
  return root;
}
const decode = (s) => s.replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
  .replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
function matches(el, sel) {
  return sel.split(',').map((x) => x.trim()).some((one) => {
    const not = one.match(/^\.([\w-]+):not\(\.([\w-]+)\)$/);
    const cls = (el.attrs.class || '').split(/\s+/);
    if (not) return cls.includes(not[1]) && !cls.includes(not[2]);
    const attr = one.match(/^\[([\w-]+)=([\w-]+)\]$/);
    if (attr) return el.attrs[attr[1]] === attr[2];
    if (one[0] === '.') return cls.includes(one.slice(1));
    return el.tag === one;
  });
}
function walk(el, where) {
  for (const a of I.ATTRS) if (el.attrs && el.attrs[a] && untranslated(decode(el.attrs[a]))) miss(where + ' [' + a + ']', decode(el.attrs[a]));
  if (el.tag === 'input' || (el.tag !== '#root' && matches(el, I.SKIP))) return;
  const elems = el.kids.filter((k) => !k.text);
  if (elems.length && elems.every((k) => I.INLINE[k.tag.toUpperCase()]) && el.inner !== undefined) {
    const k = el.inner.replace(/\s+/g, ' ').trim();
    if (I.trHtml(k) === null && untranslated(decode(k.replace(/<[^>]+>/g, '')))) miss(where + ' <' + el.tag + '>', k);
    return;
  }
  for (const k of el.kids) {
    if (k.text !== undefined) { if (untranslated(decode(k.text))) miss(where, decode(k.text)); }
    else walk(k, where);
  }
}
const html = read('index.html');
const body = parse(html.slice(html.indexOf('<body')));
walk(body, 'index.html');

// ---- 2. literals in the js/ parts -----------------------------------------------------------
// Scan one argument list or expression from `i`, returning its top-level pieces.
function scanArgs(src, i, stopAt) {
  const args = [];
  let depth = 0, cur = '', prev = '(';
  for (; i < src.length; i++) {
    const c = src[i];
    if (c === '"' || c === "'" || c === '`') {
      let j = i + 1;
      while (j < src.length && src[j] !== c) j += src[j] === '\\' ? 2 : 1;
      cur += src.slice(i, j + 1); i = j; prev = 's'; continue;
    }
    if (c === '/' && /[(,=:[!&|?{};+]/.test(prev)) {
      let j = i + 1, cls = false;
      while (j < src.length && (src[j] !== '/' || cls)) {
        if (src[j] === '\\') j++;
        else if (src[j] === '[') cls = true;
        else if (src[j] === ']') cls = false;
        j++;
      }
      cur += src.slice(i, j + 1); i = j; prev = 'r'; continue;
    }
    if ('([{'.includes(c)) depth++;
    if (')]}'.includes(c)) {
      if (depth === 0) { args.push(cur); return args; }
      depth--;
    }
    if (depth === 0 && (c === ',' || (stopAt && stopAt.includes(c)))) {
      args.push(cur);
      if (c !== ',') return args;
      cur = ''; prev = ','; continue;
    }
    cur += c;
    if (!/\s/.test(c)) prev = c;
  }
  args.push(cur);
  return args;
}
const LIT = /^\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`$]*`)\s*$/;
// The strings a plain-literal expression can evaluate to: concatenations and a top-level ternary.
function values(expr) {
  expr = expr.trim();
  const parts = splitTop(expr, '+');
  if (parts.length && parts.every((p) => LIT.test(p))) {
    return [parts.map((p) => vm.runInNewContext(p.trim())).join('')];
  }
  const q = splitTop(expr, '?');
  if (q.length === 2) {
    const ab = splitTop(q[1], ':');
    if (ab.length === 2) return values(ab[0]).concat(values(ab[1]));
  }
  return [];
}
function splitTop(s, sep) {
  const out = [];
  let depth = 0, cur = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '"' || c === "'" || c === '`') {
      let j = i + 1;
      while (j < s.length && s[j] !== c) j += s[j] === '\\' ? 2 : 1;
      cur += s.slice(i, j + 1); i = j; continue;
    }
    if ('([{'.includes(c)) depth++;
    if (')]}'.includes(c)) depth--;
    if (depth === 0 && c === sep) { out.push(cur); cur = ''; continue; }
    cur += c;
  }
  out.push(cur);
  return out;
}
// call-site regex -> which argument indexes reach the screen
const CALLS = [
  [/\btoast\(/g, [0]],
  [/\bbusy\(/g, [1]],
  [/\bconfirmAction\(/g, [0, 1, 2, 4]],
  [/\baddAction\(/g, [2]],
  [/\bsay\(/g, [1, 2]],
  [/\b(?:ksuPaint|isoPaint)\(/g, [1]],
  [/\.textContent = /g, [0], ';'],
];
const TABLES = ['VERDICT_LABEL', 'HIDE_WORDS', 'HERO_DOT', 'ISO_MODES', 'US_REASONS', 'NOTES', 'MISS_TEXT'];
for (const f of fs.readdirSync(path.join(WEBROOT, 'js')).filter((n) => n.endsWith('.js') && n !== '05-i18n.js')) {
  const src = read('js/' + f);
  for (const [re, idx, stop] of CALLS) {
    let m;
    re.lastIndex = 0;
    while ((m = re.exec(src))) {
      if (/function\s+$/.test(src.slice(Math.max(0, m.index - 9), m.index))) continue;
      const args = scanArgs(src, m.index + m[0].length, stop);
      for (const n of idx) {
        for (const v of values(args[n] || '')) {
          if (!/</.test(v) && untranslated(v)) miss('js/' + f, v);
        }
      }
    }
  }
  for (const t of TABLES) {
    const m = src.match(new RegExp('const ' + t + ' = (\\{[\\s\\S]*?\\});'));
    if (!m) continue;
    const obj = vm.runInNewContext('(' + m[1] + ')');
    for (const k of Object.keys(obj)) {
      const v = obj[k];
      const shown = t === 'MISS_TEXT' ? v : Array.isArray(v) ? [v[1]] : v && typeof v === 'object' ? [v.label] : [v];
      for (const s of shown) {
        for (const part of String(s).split(' · ')) if (untranslated(part)) miss('js/' + f + ' ' + t, part);
      }
    }
  }
}

// ---- 3. templated strings, one instance each --------------------------------------------------
const SAMPLES = [
  'NoMount stays paused after a reboot. To bring it back, tap Resume first.',
  'Turn off Example Fonts?',
  'New · another update is waiting',
  'Could not turn the module off. x',
  '3 apps match · type to filter',
  '12 apps · type to filter',
  'Hidden apps · 2 of 3 · 1 to apply',
  'Hidden apps · 3',
  'Left out: boot.log, dmesg-nomount.txt',
  'active · via *.duckdetector · uid 10213',
  'saved · tap Apply · uid 10388',
  'active · not saved · uid 10402',
  'pattern · no app matches yet',
  'pattern refused: `*` is only allowed at the start and/or end',
  'KernelSU is set to “Umount modules” for 3 apps, but NoMount isn’t hiding from them.',
  'KernelSU is set to “Umount modules” for 1 app, but NoMount isn’t hiding from it.',
  'Add these 3 apps',
  'Hide from these 3 apps?',
  'Hide from com.example.bank?',
  'Hide all 3',
  'com.example.bank is hidden',
  'Shown until reboot · 1',
  'com.example.bank is shown until reboot',
  'Show your modules to com.example.bank until reboot?',
  'Use this to test whether hiding is what breaks the app. It sees everything the Suite serves until the phone restarts or you tap Hide again. Not for a banking app: it can remember what it saw. KernelSU still unmounts modules for this app. These share its app ID and are shown too: com.a, com.b',
  'Use this to test whether hiding is what breaks the app. It sees everything the Suite serves until the phone restarts or you tap Hide again. Not for a banking app: it can remember what it saw. Which other apps share its app ID could not be checked. They are shown too.',
  'shown until reboot · uid 10388',
  '3 apps are hidden',
  "Each one is added to your hide list, the same as Hide from app. They see the stock ROM, so your module changes don't apply inside them. com.a com.b",
  "They now see the stock ROM, so your module changes don't apply inside them. Any that are open keep what they already saw until they restart. com.a com.b",
  'Every file your modules add outside my_* partitions disappears straight away and apps see the stock ROM there; anything relying on an injected file may misbehave until you put them back. my_* rules stay until the next boot, because those paths change only at boot. Nothing is uninstalled: Reload brings the rest back, mounts taken over come back at the next Take over, and a reboot restores all of it.',
  'Every file your modules add outside my_* partitions disappears straight away and apps see the stock ROM there; anything relying on an injected file may misbehave until you put them back. my_* rules stay until the next boot, because those paths change only at boot. Nothing is uninstalled: Reload brings the rest back, mounts taken over come back at the next Take over, and a reboot restores all of it. The 2 paths you hid in Hiding → Hidden paths become visible to every app until you tap Reload.',
  '2 findings · open Checks',
  'no rules: 4 planned file(s) unserved, press Reload',
  'Needs action · FAIL',
  'Check this · WARN',
  '2 hidden, 1 failed',
  '1 saved for when installed',
  '0 hidden, 1 failed · 1 saved for when installed',
  '3 app(s) hidden',
  'The hide run did not finish: 2 hidden, 1 not',
  'engine 1.36.14, this Suite has 1.36.15',
  'engine v36 · 1.36.14 · in kernel',
  'Reloaded · 3 files added, 1 removed · 2 wait for a reboot',
  'Reloaded · 1 file changed · 1 hidden path refused by the safety check',
  'Reloaded · nothing changed',
  'Nothing taken over',
  'Mounts taken over · 1 failed',
  'Saved. It applies at the next boot',
  'applies at the next boot',
  'Saved, but it stays hidden: it replaces a stock file',
  'it replaces a stock file, so hidden apps get the stock one',
  'stays hidden',
  'Nothing taken over · 3 failed · see output',
  '. FinaSU did not call NoMount: its Folk Mount setting is Built-in (Magic Mount). Set it to Automatic, then reboot.',
  '. FinaSU serves your modules itself, because the Suite has no engine for this kernel.',
  '. The manager did not run NoMount’s mount script. Reboot. If it happens again, tap Report a problem in Checks.',
  'Could not open a browser. Go to github.com/Bouteillepleine/NoMount-Suite, then Issues.',
  'Why does My Bank still find root?',
  'It can see 2 module mounts: /system/a, /system/b.',
  'It can see 1 module mount.',
  'It sees 2 files that stay visible to hidden apps. See Always visible in Hiding.',
  'Accepted (2)',
  '2 accepted',
  '· 2 accepted',
  'clean, 2 accepted',
  '15 checks ran across plan and device. Nothing else to report.',
  'NoMount comes back on',
];
// The lines of "Why does this app still find root?".
const why = read('js/50-apps.js').match(/function whyLines[\s\S]*?\n  \}/)[0];
for (const m of why.matchAll(/(?:push|return|\? |: )\(?\[?((?:"[^"]*"(?:\s*\+\s*)?)+)/g)) {
  const s = vm.runInNewContext(m[1].trim().replace(/\+$/, ''));
  if (/^[A-Z].*\.$/.test(s) && untranslated(s)) miss('js/50-apps.js whyLines', s);
}
for (const s of SAMPLES) if (untranslated(s) || I.tr(s) === null) miss('sample', s);

// ---- 4. what `nomount check` and `nomount absorb` print ------------------------------------------
// Words that stay as they are inside Chinese, next to paths, `commands` and names with _ / : or a digit.
const TERMS = new Set([...ALLOW, ...('app-zygote ghostpaths APK DenyList Zygisk Xposed Magisk ROM FIFO FD EROFS ENOENT apkscope bind chroot erofs ' +
  'exec find forkSystemServer fork ghost hook hosts inode maps mirror nsenter open pid readdir redacted rmdir root ' +
  'seccomp Seccomp setgroups setresuid shell stat tmpfs vs WebUI xattr zip').split(' ')]);
function leftover(s) {
  return (s.replace(/`[^`]*`/g, ' ').replace(/(^|[^\w.])\/[\w./~=-]+/g, '$1 ').replace(/com\.demo\.app|--include-dirs|product\(3\) system\(4\)|\.replace\b/g, ' ')
    .match(/[A-Za-z][\w./*@:-]*/g) || [])
    .filter((w) => !/[_\d/*@:]|\.(?:sh|txt|log|list|conf|ko)$/.test(w) && !TERMS.has(w.replace(/[.-]+$/, '')));
}
function shown(where, s, out) {
  if (out === null) { miss(where + ' (no Chinese)', s); return; }
  const left = leftover(out);
  if (left.length) miss(where + ' (left in English: ' + left.join(' ') + ')', s);
}
const X = require('./webui-findings.js').findings(ROOT);
for (const e of X.errors) misses.push(e);
for (const k of ['names', 'meanings', 'fixes']) for (const [w, s] of X[k]) shown(w, s, I.tr(s));
for (const [w, s] of X.owners) shown(w + ' owner', s, I.trHtml('From: <b>' + s + '</b>').replace(/<\/?b>/g, ''));
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
// The Status card shows a meaning inside its own sentence.
for (const [w, s] of X.meanings) {
  if (/\.$/.test(s)) shown(w + ' on Status', s, decode(I.trHtml(esc(s).replace(/&quot;/g, '"') + ' Open <b>Checks</b>.').replace(/<\/?b>/g, '')));
}
// Take over shows the whole output as one text, Scan one row a line, built by the page's own code.
const all = X.lines.map(([, s]) => s);
shown('src/absorb.rs, as Take over shows it', all[0] + ' ...', I.tr(all.join('\n')));
const rules = read('js/40-rules.js');
const scan = (rules.match(/const KINDS = \[[\s\S]*?\n      \];\n[\s\S]*?box\.innerHTML = lines\.map\((function \(l\) \{[\s\S]*?\n      \})\)\.join/) || [])[0];
if (!scan) misses.push('js/40-rules.js: the code that draws a Scan line was not found');
else {
  const draw = vm.runInNewContext('(function (esc) {' + scan.replace(/box\.innerHTML = lines\.map\(/, 'return (').replace(/\)\.join$/, ');') + '})')(esc);
  for (const [w, s] of X.lines) {
    for (const m of draw(s).matchAll(/<(?:div|span) class="(empty|ab-why|tag[^"]*)">([^<]*)</g)) {
      const text = decode(m[2]);
      if (leftover(text).length) shown(w + ' as Scan shows it', text, I.tr(text));
    }
  }
}
const uniq = (k) => new Set(X[k].map(([, s]) => s)).size;
const sites = (k) => new Set(X[k].map(([w]) => w)).size;
const found = `${uniq('names')} names, ${uniq('meanings')} forms of ${sites('meanings')} meanings, ${uniq('fixes')} button texts, ` +
  `${uniq('lines')} forms of ${sites('lines')} absorb lines`;

if (misses.length) {
  console.error(misses.length + ' string(s) show in English on the zh-CN page:');
  for (const m of misses) console.error('  ' + m);
  process.exit(1);
}
console.log('zh-CN coverage OK');
console.log(`  from src: ${found}`);
console.log(`  not checked: ${X.quiet} texts of rows the page never shows, ${X.stderr} absorb error lines`);
