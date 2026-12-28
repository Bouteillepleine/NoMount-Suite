// The texts of every finding the Checks page can show, read from the Rust sources.
//
// Used by webui-i18n.js. No build: a small reader follows string literals, format!, if/match,
// local variables, closures and constants, and fills {placeholders} with sample values. What it
// cannot follow is returned as an error, never skipped, so it has to be given a sample below.
'use strict';
const fs = require('fs');
const path = require('path');

const P1 = '/system/etc/demo_a.xml', P2 = '/system/etc/demo_b.xml';
const SOME = [P1, P1 + ', ' + P2 + ' and 4 more'];
const TWO = [P1 + ', ' + P2];
const SRC = '/data/adb/modules/demo_one/system/etc/demo_a.xml', ERR = 'error_text (os_error 13)';
const NS = ['zygote64 (pid_812)', 'zygote64 (pid_812), zygote (pid_813)'];
const MOD = ['demo_one'], MODS = ['demo_one', 'demo_one, demo_two'];

// Values that exist only on a phone. Key: the expression, or fn:expression for one function.
const SAMPLE = {
  // modules and apps
  'm': MOD, 'id': MOD, 'module': MOD, 'e.module': MOD, 'winner': MOD, 'w.by': MOD, 'w.own': ['demo_two'], 'pkg': ['com.demo.app'],
  'o.join(", ")': MODS, 'owners.join(", ")': MODS, 'owners_of(&all).join(", ")': MODS, 'losers.join(", ")': MODS,
  'mount_findings:owner': MOD, 'elsewhere_findings:owner': MOD,
  'ghost_sample_findings:who': ['a hidden app', 'hidden uid <redacted>'],
  // paths, alone and in lists
  't_str': [P1], 'dest': ['/data/demo_x'], 'part': ['my_demo'], 'h': [P1 + ' (root=/demo.img, dev=7:1)'],
  's.visible': [P1], 's.leaked': [P1], 's.unlike': [P1 + ' (rmdir EROFS vs ENOENT)'],
  'released.join(", ")': TWO, 'held.join(", ")': TWO, 'gone.join(", ")': TWO, 'foreign.join(", ")': TWO,
  'listed.iter().take(3).cloned().collect::<Vec<_>>().join(", ")': TWO,
  'parts.into_iter().collect::<Vec<_>>().join(", ")': ['/my_demo', '/my_demo, /odm_dlkm'],
  'first_few(&at, 3)': SOME,
  'mount_findings:first_few(&at, 3)': [...SOME, P1 + ' <- /mnt/demo_x'],
  'elsewhere_findings:first_few(&at, 3)': [`${P1} (from ${SRC})`, `${P1} (from ${SRC}), ${P2} (from ${SRC}) and 4 more`],
  // the rest
  'e': [ERR], 'seen.join(", ")': NS, 'e.seen_in': [NS[0]], 'parts.join(" ")': ['product(3) system(4)'],
  'have': ['1.36.15', 'unnumbered'], 'want': ['1.36.18'], 'engine_v': ['26'], 'k': ['Whiteout'], 'r.kind': ['Inject_1'],
  'list(&off)': ['guard_demo_line'], 'script': ['service.sh', 'helpers/mount.sh'], 'hit': ['mount_demo.sh'],
  'n': ['3'], 'd': ['3'], 'count': ['60'], 'mode': ['2'], 'tmpfs.leaked': ['3'],
};
const NUM = ['3'];
const NUMERIC = new Set(['usize', 'u8', 'u16', 'u32', 'u64', 'i32', 'i64']);
const PASS = new Set(['into', 'to_string', 'to_owned', 'clone', 'cloned', 'as_str', 'as_ref', 'as_deref', 'trim',
  'unwrap_or_default', 'collect', 'iter', 'into_iter', 'to_string_lossy', 'into_owned']);
const KNOWN = new Set([...PASS, 'len', 'count', 'display', 'unwrap_or', 'unwrap_or_else', 'map', 'take', 'join']);
const SHOWN = { fail: 1, soft: 1, unmeasured: 1, reboot: 1 }, QUIET = { pass: 1, na: 1 };
const QUIET_LEVELS = new Set(['Info', 'NotApplicable', 'Pass', 'Note']);

class Unread extends Error {}

function tokenize(src) {
  const out = [];
  let i = 0, line = 1;
  const push = (k, v) => out.push({ k, v, line });
  while (i < src.length) {
    const c = src[i];
    if (c === '\n') { line++; i++; continue; }
    if (/\s/.test(c)) { i++; continue; }
    if (src.startsWith('//', i)) { while (i < src.length && src[i] !== '\n') i++; continue; }
    if (src.startsWith('/*', i)) {
      const e = src.indexOf('*/', i) + 2;
      line += src.slice(i, e).split('\n').length - 1; i = e; continue;
    }
    const raw = /^(?:b|c)?r(#*)"/.exec(src.slice(i, i + 12));
    if (raw) {
      const end = '"' + raw[1], s = i + raw[0].length, e = src.indexOf(end, s);
      push('str', src.slice(s, e));
      line += src.slice(i, e).split('\n').length - 1; i = e + end.length; continue;
    }
    if (c === '"' || (/[bc]/.test(c) && src[i + 1] === '"')) {
      let j = i + (c === '"' ? 1 : 2), v = '';
      const at = line;
      while (src[j] !== '"') {
        if (src[j] === '\\') {
          const n = src[j + 1];
          if (n === '\n') { j += 2; line++; while (/\s/.test(src[j])) { if (src[j] === '\n') line++; j++; } continue; }
          if (n === 'u') { const e = src.indexOf('}', j); v += String.fromCodePoint(parseInt(src.slice(j + 3, e), 16)); j = e + 1; continue; }
          if (n === 'x') { v += String.fromCharCode(parseInt(src.slice(j + 2, j + 4), 16)); j += 4; continue; }
          v += { n: '\n', t: '\t', r: '\r', 0: '\0' }[n] || n; j += 2; continue;
        }
        if (src[j] === '\n') line++;
        v += src[j++];
      }
      out.push({ k: 'str', v, line: at }); i = j + 1; continue;
    }
    const chr = /^b?'(?:\\(?:u\{[^}]*\}|x..|.)|[^\\'])'/.exec(src.slice(i, i + 14));
    if (chr) { push('chr', chr[0].replace(/^b?'|'$/g, '')); i += chr[0].length; continue; }
    const word = /^(?:'?[A-Za-z_][A-Za-z0-9_]*|\d[A-Za-z0-9_]*(?:\.\d+)?)/.exec(src.slice(i, i + 120));
    if (word) { push(/^\d/.test(word[0]) ? 'num' : 'id', word[0]); i += word[0].length; continue; }
    const two = src.slice(i, i + 2);
    if (['=>', '::', '->', '==', '!=', '<=', '>=', '&&', '||', '..'].includes(two)) { push('p', two); i += 2; continue; }
    push('p', c); i++;
  }
  return out;
}

class File {
  constructor(name, src) {
    this.name = name;
    this.t = tokenize(src);
    this.pairs();
    this.dropTests();
    this.pairs();
    this.fns = [];
    this.scan();
  }
  pairs() {
    this.m = [];
    const st = [];
    this.t.forEach((x, i) => {
      if (x.k !== 'p') return;
      if ('([{'.includes(x.v)) st.push(i);
      else if (')]}'.includes(x.v)) { const o = st.pop(); this.m[o] = i; this.m[i] = o; }
    });
  }
  dropTests() {
    const keep = [];
    for (let i = 0; i < this.t.length; i++) {
      if (this.is(i, '#') && this.text(i + 1, i + 7) === '[cfg(test)]') {
        i = this.m[i + 1] + 1;
        while (this.is(i, '#')) i = this.m[i + 1] + 1;
        while (!this.is(i, ';') && !this.is(i, '{')) i = this.m[i] > i ? this.m[i] + 1 : i + 1;
        if (this.is(i, '{')) i = this.m[i];
        continue;
      }
      keep.push(this.t[i]);
    }
    this.t = keep;
  }
  is(i, v) { return this.t[i] && this.t[i].k !== 'str' && this.t[i].v === v; }
  id(i) { return this.t[i] && this.t[i].k === 'id' ? this.t[i].v : null; }
  text(s, e) {
    let out = '';
    for (let i = s; i < e; i++) {
      const x = this.t[i];
      out += (out && /\w$/.test(out) && /^\w/.test(x.v) && x.k !== 'str' ? ' ' : '') +
        (x.k === 'str' ? JSON.stringify(x.v) : x.v) + (x.k === 'p' && x.v === ',' ? ' ' : '');
    }
    return out;
  }
  // Pieces of [s, e) split at a top-level separator.
  split(s, e, sep) {
    const out = [];
    let from = s;
    for (let i = s; i < e; i++) {
      if (this.m[i] > i) { i = this.m[i]; continue; }
      if (this.is(i, sep)) { out.push([from, i]); from = i + 1; }
    }
    if (from < e) out.push([from, e]);
    return out;
  }
  // Closure parameters hold commas that are not separators: |a, b| x
  args(open) {
    const s = open + 1, e = this.m[open], out = [];
    let from = s;
    for (let i = s; i < e; i++) {
      if (this.m[i] > i) { i = this.m[i]; continue; }
      if (this.is(i, '|')) { while (!this.is(++i, '|')); continue; }
      if (this.is(i, ',')) { out.push([from, i]); from = i + 1; }
    }
    if (from < e) out.push([from, e]);
    return out;
  }
  params(list) {
    return list.map(([s, e]) => {
      let c = s;
      while (c < e && !this.is(c, ':')) c = this.m[c] > c ? this.m[c] + 1 : c + 1;
      const names = [];
      for (let i = s; i < c; i++) if (this.id(i) && !/^(mut|ref|_)$/.test(this.id(i))) names.push(this.id(i));
      return { names, type: this.text(c + 1, e) };
    });
  }
  scan() {
    for (let i = 0; i < this.t.length; i++) {
      if (!(this.id(i) === 'fn' && this.id(i + 1))) continue;
      let p = i + 2;
      if (this.is(p, '<')) { let d = 0; do { if (this.is(p, '<')) d++; if (this.is(p, '>')) d--; p++; } while (d); }
      if (!this.is(p, '(')) continue;
      let b = this.m[p] + 1;
      while (!this.is(b, '{') && !this.is(b, ';')) b = this.m[b] > b ? this.m[b] + 1 : b + 1;
      if (!this.is(b, '{')) continue;
      const ret = this.is(this.m[p] + 1, '->') ? [this.m[p] + 2, b] : null;
      this.fns.push({ name: this.id(i + 1), params: this.params(this.args(p)), ret, open: b, close: this.m[b] });
    }
  }
  fnAt(i) {
    let hit = null;
    for (const f of this.fns) if (f.open < i && i < f.close && (!hit || f.open > hit.open)) hit = f;
    return hit;
  }
}

class Reader {
  constructor(root) {
    this.root = root;
    this.files = {};
    for (const dir of ['', 'cli/']) {
      for (const f of fs.readdirSync(path.join(root, 'src', dir)).filter((x) => x.endsWith('.rs'))) {
        this.files[dir + f] = new File(dir + f, fs.readFileSync(path.join(root, 'src', dir, f), 'utf8'));
      }
    }
    this.busy = new Set();
    // Struct fields that are numbers everywhere they are declared.
    const kind = {};
    for (const f of Object.values(this.files)) {
      for (let i = 0; i < f.t.length; i++) {
        if (f.id(i) !== 'struct' || !f.is(i + 2, '{')) continue;
        for (const [s, e] of f.args(i + 2)) {
          let c = s;
          while (c < e && !f.is(c, ':')) c++;
          (kind[f.id(c - 1)] = kind[f.id(c - 1)] || new Set()).add(f.text(c + 1, e));
        }
      }
    }
    this.fields = new Set(Object.keys(kind).filter((k) => [...kind[k]].every((t) => NUMERIC.has(t))));
  }
  number(f, s, e) {
    const txt = f.text(s, e);
    return !txt.includes('"') && (/\.(len|count)\(\)( ?as \w+)?$/.test(txt) || /\.len\(\)( ?as \w+)?(-|\.saturating_sub\()/.test(txt) ||
      /^\w+(\.\w+)*([-+]\w+(\.\w+)*)+$/.test(txt) || (/^\w+(\.\w+)+$/.test(txt) && this.fields.has(txt.split('.').pop())));
  }
  bad(f, i, why) { return new Unread(`src/${f.name}:${f.t[i] ? f.t[i].line : '?'}: ${why}`); }

  // Every value an expression can have.
  eval(f, s, e, env) {
    while (s < e && (f.is(s, '&') || f.is(s, '*') || f.id(s) === 'mut' || f.id(s) === 'return')) s++;
    while (e > s && f.is(e - 1, ';')) e--;
    if (s >= e) throw this.bad(f, s, 'an empty expression');
    const txt = f.text(s, e), fn = f.fnAt(s);
    if (env && e === s + 1 && env[txt]) return env[txt]();
    const scoped = (fn ? fn.name : '') + ':' + txt;
    if (SAMPLE[scoped]) return SAMPLE[scoped];
    if (LINKS[scoped]) return LINKS[scoped](this);
    if (SAMPLE[txt]) return SAMPLE[txt];
    if (this.number(f, s, e)) return NUM;
    // primary
    let v, p;
    // What comes before .map() is a list of data: only the closure makes text.
    let q = s;
    for (let i = s; i < e; i++) {
      if (f.m[i] > i) { i = f.m[i]; continue; }
      if (f.is(i, '.') && f.id(i + 1) === 'map' && f.is(i + 2, '(') && f.is(i + 3, '|')) q = i;
    }
    if (q > s) { v = null; p = q; }
    else if (f.t[s].k === 'str') { v = [f.t[s].v]; p = s + 1; }
    else if (f.t[s].k === 'chr') { v = [f.t[s].v]; p = s + 1; }
    else if (f.t[s].k === 'num') { v = NUM; p = s + 1; }
    else if (f.is(s, '{')) { v = this.block(f, s, env); p = f.m[s] + 1; }
    else if (f.is(s, '(')) { v = this.eval(f, s + 1, f.m[s], env); p = f.m[s] + 1; }
    else if (f.id(s) === 'if') { [v, p] = this.ifs(f, s, env); }
    else if (f.id(s) === 'match') {
      let b = s + 1;
      while (!f.is(b, '{')) b = f.m[b] > b ? f.m[b] + 1 : b + 1;
      v = union(this.arms(f, b).map(([a, z]) => this.eval(f, a, z, env)));
      p = f.m[b] + 1;
    } else if (f.id(s)) {
      p = s + 1;
      while (f.is(p, '::') && f.id(p + 1)) p += 2;
      const name = f.id(p - 1), full = f.text(s, p);
      if (f.is(p, '!')) {
        const a = f.args(p + 1);
        if (name !== 'format') throw this.bad(f, s, `the macro ${name}!`);
        v = this.format(f, a, env); p = f.m[p + 1] + 1;
      } else if (f.is(p, '(')) {
        const a = f.args(p);
        if (full === 'String::new') v = [''];
        else if (['Some', 'Ok', 'String::from'].includes(full)) v = this.eval(f, a[0][0], a[0][1], env);
        else v = this.call(f, s, name, a, env);
        p = f.m[p] + 1;
      } else if (full === 'None') v = [''];
      else if (f.is(p, '.') && /^\w+(\.\w+)*\.display\(\)(\.to_string\(\))?$/.test(txt)) return [P1];
      else if (f.is(p, '.') && f.id(p + 1) && !f.is(p + 2, '(')) throw this.bad(f, s, `no sample for ${txt}`);
      else if (f.is(p, '.') && !KNOWN.has(f.id(p + 1)) && this.fn(f, f.id(p + 1))) {
        v = this.call(f, s, f.id(p + 1), f.args(p + 2), env); p = f.m[p + 2] + 1;
      }
      else v = this.ident(f, s, name, env);
    } else throw this.bad(f, s, `cannot follow ${txt.slice(0, 60)}`);
    // .method() chain
    while (p < e) {
      if (!f.is(p, '.') || !f.id(p + 1)) throw this.bad(f, p, `cannot follow ${txt.slice(0, 60)}`);
      const name = f.id(p + 1);
      let o = p + 2;
      if (f.is(o, '::')) { while (!f.is(o, '(')) o++; }
      if (!f.is(o, '(')) throw this.bad(f, p, `no sample for ${txt.slice(0, 80)}`);
      const a = f.args(o);
      if (name === 'len' || name === 'count') v = NUM;
      else if (name === 'display') v = [P1];
      else if (name === 'unwrap_or') v = union([v, this.eval(f, a[0][0], a[0][1], env)]);
      else if (name === 'unwrap_or_else') v = union([v, this.closure(f, a[0], env)]);
      else if (name === 'map') v = f.is(a[0][0], '|') ? pieces(this.closure(f, a[0], env)) : v;
      else if (name === 'take') v = v;
      else if (name === 'unwrap_or_default') v = union([v, ['']]);
      else if (name === 'join') {
        const sep = this.eval(f, a[0][0], a[0][1], env)[0], all = (v.all || v).filter(Boolean);
        v = union([v, all.length > 1 ? [all.join(sep)] : []]);
      } else if (!PASS.has(name)) throw this.bad(f, p, `no sample for ${txt.slice(0, 80)}`);
      p = f.m[o] + 1;
    }
    return v;
  }
  block(f, open, env) {
    const st = f.split(open + 1, f.m[open], ';');
    if (!st.length) throw this.bad(f, open, 'an empty block');
    let [s, e] = st[st.length - 1];
    // Statements that end in a block carry no `;`.
    for (;;) {
      if (!/^(if|for|while|match|let)$/.test(f.id(s) || '')) break;
      let b = s;
      while (b < e && !f.is(b, '{')) b = f.m[b] > b ? f.m[b] + 1 : b + 1;
      let n = f.m[b] + 1;
      while (f.id(n) === 'else') { while (!f.is(n, '{')) n++; n = f.m[n] + 1; }
      if (n >= e || f.is(n, '.')) break;
      s = n;
    }
    return this.eval(f, s, e, env);
  }
  ifs(f, s, env) {
    const vals = [];
    let p = s;
    for (;;) {
      while (!f.is(p, '{')) p = f.m[p] > p ? f.m[p] + 1 : p + 1;
      vals.push(this.block(f, p, env));
      p = f.m[p] + 1;
      if (f.id(p) !== 'else') break;
      p++;
    }
    return [union(vals), p];
  }
  arms(f, open) {
    const out = [], end = f.m[open];
    let i = open + 1;
    while (i < end) {
      while (!f.is(i, '=>')) i = f.m[i] > i ? f.m[i] + 1 : i + 1;
      const s = ++i;
      if (f.is(s, '{')) { i = f.m[s] + 1; if (!f.is(i, '.')) { out.push([s, i]); if (f.is(i, ',')) i++; continue; } }
      while (i < end && !f.is(i, ',')) i = f.m[i] > i ? f.m[i] + 1 : i + 1;
      out.push([s, i]); i++;
    }
    return out;
  }
  closure(f, [s, e], env) {
    if (f.is(s, '||')) return this.eval(f, s + 1, e, env);
    if (!f.is(s, '|')) throw this.bad(f, s, `cannot follow ${f.text(s, e).slice(0, 60)}`);
    let p = s + 1;
    while (!f.is(p, '|')) p++;
    return this.eval(f, p + 1, e, env);
  }
  format(f, a, env) {
    const lit = this.eval(f, a[0][0], a[0][1], env)[0];
    const parts = [], vals = [];
    let last = 0, pos = 1;
    const re = /\{\{|\}\}|\{([^{}]*)\}/g;
    let m, cur = '';
    while ((m = re.exec(lit))) {
      cur += lit.slice(last, m.index); last = re.lastIndex;
      if (m[0] === '{{' || m[0] === '}}') { cur += m[0][0]; continue; }
      const name = m[1].split(':')[0];
      parts.push(cur); cur = '';
      if (name) vals.push(this.ident(f, a[0][0], name, env));
      else {
        const x = a[pos++];
        if (!x) throw this.bad(f, a[0][0], 'format! has too few arguments');
        vals.push(this.eval(f, x[0], x[1], env));
      }
    }
    cur += lit.slice(last);
    const build = (pick) => parts.map((p, i) => p + vals[i][pick === null || pick[0] !== i ? 0 : pick[1]]).join('') + cur;
    const out = [build(null)];
    vals.forEach((v, i) => { for (let k = 1; k < v.length; k++) out.push(build([i, k])); });
    return out;
  }
  // A call to a closure or function of these sources: its result, with the arguments put in.
  call(f, at, name, a, env) {
    const c = this.local(f, at, name);
    if (c && c.closure) {
      const inner = {};
      c.params.forEach((p, i) => p.names.forEach((n) => {
        if (a[i]) inner[n] = () => NUMERIC.has(p.type) ? NUM : this.eval(f, a[i][0], a[i][1], env);
      }));
      return this.eval(f, c.s, c.e, inner);
    }
    const g = this.fn(f, name);
    if (!g) throw this.bad(f, at, `no sample for ${name}()`);
    return this.guard(g.f.name + ':' + g.fn.open, () => this.block(g.f, g.fn.open, null));
  }
  fn(f, name) {
    for (const g of [f, ...Object.values(this.files)]) {
      const hit = g.fns.filter((x) => x.name === name);
      if (hit.length === 1) return { f: g, fn: hit[0] };
    }
    return null;
  }
  guard(key, run) {
    if (this.busy.has(key)) throw new Unread(key + ' refers to itself');
    this.busy.add(key);
    try { return run(); } finally { this.busy.delete(key); }
  }
  // The nearest `let` before `at` that binds `name`, in the same function.
  local(f, at, name) {
    const fn = f.fnAt(at);
    if (!fn) return null;
    for (let i = at - 1; i > fn.open; i--) {
      if (f.id(i) !== 'let') continue;
      let q = i + 1;
      while (!f.is(q, '=') && !f.is(q, ';')) q = f.m[q] > q ? f.m[q] + 1 : q + 1;
      if (!f.is(q, '=')) continue;
      let c = i + 1;
      while (c < q && !f.is(c, ':')) c = f.m[c] > c ? f.m[c] + 1 : c + 1;
      let elem = -1, hit = false;
      if (f.is(i + 1, '(')) {
        f.args(i + 1).forEach(([s, e], n) => { for (let k = s; k < e; k++) if (f.id(k) === name) { elem = n; hit = true; } });
      } else for (let k = i + 1; k < c; k++) if (f.id(k) === name) hit = true;
      if (!hit) continue;
      let z = q + 1;
      while (!f.is(z, ';') && !(f.id(z) === 'else' && f.is(z + 1, '{') && !f.is(z - 1, '}'))) z = f.m[z] > z ? f.m[z] + 1 : z + 1;
      if (z >= at) continue;
      const type = f.text(c + 1, q);
      if (f.is(q + 1, '|') || f.is(q + 1, '||')) {
        let p = q + 2;
        if (f.is(q + 1, '|')) { while (!f.is(p, '|')) p++; p++; }
        const pend = p - 1;
        if (f.is(p, '->')) while (!f.is(p, '{')) p++;
        return { closure: true, params: f.is(q + 1, '||') ? [] : f.params(this.commas(f, q + 2, pend)), s: p, e: z, let: i };
      }
      return { s: q + 1, e: z, type, elem, let: i };
    }
    return null;
  }
  commas(f, s, e) { return f.split(s, e, ','); }
  ident(f, at, name, env) {
    if (env && env[name]) return env[name]();
    const fn = f.fnAt(at), scoped = (fn ? fn.name : '') + ':' + name;
    const from = this.unwrapped(f, at, name, fn);
    if (from) return from(this);
    if (SAMPLE[scoped]) return SAMPLE[scoped];
    if (LINKS[scoped]) return LINKS[scoped](this);
    if (SAMPLE[name]) return SAMPLE[name];
    const k = this.constant(f, at, name);
    if (k) return k;
    const l = this.local(f, at, name);
    // A parameter of a closure around this point hides an earlier `let`.
    const p = this.parameter(f, at, name, fn, l ? l.let : -1);
    if (p) return p;
    if (l && !l.closure) {
      if (NUMERIC.has(l.type) || (f.t[l.s].k === 'num' && l.e === l.s + 1)) return NUM;
      return this.guard(f.name + ':' + l.s, () => {
        if (l.elem >= 0) return this.tuple(f, l.s, l.e, l.elem, env);
        const init = f.text(l.s, l.e);
        const base = init === 'Vec::new()' ? [] : this.eval(f, l.s, l.e, env);
        const more = [];
        for (let i = l.e; i < at; i++) {
          if (f.id(i) === name && f.is(i + 1, '.') && /^push(_str)?$/.test(f.id(i + 2) || '')) {
            const a = f.args(i + 3)[0];
            more.push(this.eval(f, a[0], a[1], env));
          } else if (f.id(i) === name && f.is(i + 1, '=') && /^[;{}]$/.test(f.t[i - 1].v)) {
            base.push(...this.eval(f, i + 2, this.end(f, i), env));
          }
        }
        if (!more.length) return base;
        const v = union([base, ...more].map((x) => x.map((s) => s)));
        v.all = (base.length ? [base[0]] : []).concat(more.map((x) => x[0]));
        if (base.length) v.push(v.all.join(''));
        return v;
      });
    }
    for (let i = at; fn && i > fn.open; i--) {
      if (f.id(i) === 'for' && f.id(i + 1) === name && f.id(i + 2) === 'in') {
        return f.is(i + 3, '[') ? union(f.args(i + 3).map(([a, z]) => this.eval(f, a, z, null)))
          : this.ident(f, i, f.id(i + 3), null);
      }
    }
    throw this.bad(f, at, `no sample for {${name}}`);
  }
  // `if let Some(name) = callee(...) {` around this point.
  unwrapped(f, at, name, fn) {
    for (let i = at; fn && i > fn.open; i--) {
      if (!(f.id(i) === 'let' && f.is(i + 2, '(') && f.id(i + 3) === name && f.is(i + 5, '='))) continue;
      let b = i + 6;
      while (!f.is(b, '{') && !f.is(b, ';')) b = f.m[b] > b ? f.m[b] + 1 : b + 1;
      if (!f.is(b, '{') || f.m[b] < at) continue;
      let c = i + 6;
      while (c < b && !f.is(c, '(')) c++;
      if (LINKS[f.id(c - 1) + '()']) return LINKS[f.id(c - 1) + '()'];
    }
    return null;
  }
  // A closure or function parameter: what its callers pass.
  parameter(f, at, name, fn, after) {
    if (!fn) return null;
    for (let i = at; i > Math.max(fn.open, after); i--) {
      if (!(f.is(i, '|') && f.is(i - 1, '=') && f.id(i - 2))) continue;
      const c = this.local(f, this.end(f, i) + 1, f.id(i - 2));
      if (!c || !c.closure || !(c.s <= at && at < c.e)) continue;
      const n = c.params.findIndex((p) => p.names.includes(name));
      if (n < 0) continue;
      if (NUMERIC.has(c.params[n].type)) return NUM;
      return this.callers(f, f.id(i - 2), n, c.e, fn.close);
    }
    const n = fn.params.findIndex((p) => p.names.includes(name));
    if (n < 0) return null;
    if (NUMERIC.has(fn.params[n].type)) return NUM;
    const self = fn.params.some((p) => p.names.includes('self')) ? 1 : 0;
    return this.callers(f, fn.name, n - self, 0, f.t.length);
  }
  end(f, i) { while (!f.is(i, ';')) i = f.m[i] > i ? f.m[i] + 1 : i + 1; return i; }
  callers(f, name, n, from, to) {
    const vals = [];
    for (let i = from; i < to; i++) {
      if (f.id(i) === name && f.is(i + 1, '(') && f.id(i - 1) !== 'fn') {
        const a = f.args(i + 1);
        if (a[n]) vals.push(this.eval(f, a[n][0], a[n][1], null));
      }
    }
    if (!vals.length) throw new Unread(`src/${f.name}: nothing calls ${name}()`);
    return union(vals);
  }
  constant(f, at, name) {
    if (!/^[A-Z][A-Z0-9_]*$/.test(name)) return null;
    const fn = f.fnAt(at);
    let hit = null;
    const look = (g, s, e) => {
      for (let i = s; i < e && !hit; i++) {
        if (g.id(i) === 'const' && g.id(i + 1) === name) {
          let q = i + 2;
          while (!g.is(q, '=')) q++;
          hit = [g, q + 1, this.end(g, q)];
        }
      }
    };
    if (fn) look(f, fn.open, fn.close);
    for (const g of [f, ...Object.values(this.files)]) if (!hit) look(g, 0, g.t.length);
    if (!hit) return null;
    const [g, s, e] = hit;
    if (g.t[s].k === 'num') return NUM;
    if (g.is(s, '[')) return union(g.args(s).map(([a, z]) => this.eval(g, a, z, null)));
    return this.eval(g, s, e, null);
  }
  // Element n of an expression that is a tuple, through match arms and local closures.
  tuple(f, s, e, n, env) {
    if (f.is(s, '(') && f.m[s] === e - 1) { const a = f.args(s)[n]; return this.eval(f, a[0], a[1], env); }
    if (f.is(s, '{') && f.m[s] === e - 1) {
      const st = f.split(s + 1, f.m[s], ';'), z = st[st.length - 1];
      return this.tuple(f, z[0], z[1], n, env);
    }
    if (f.id(s) === 'match') {
      let b = s + 1;
      while (!f.is(b, '{')) b = f.m[b] > b ? f.m[b] + 1 : b + 1;
      return union(this.arms(f, b).map(([a, z]) => this.tuple(f, a, z, n, env)));
    }
    if (f.id(s) === 'if') {
      const vals = [];
      for (let p = s; ;) {
        while (!f.is(p, '{')) p = f.m[p] > p ? f.m[p] + 1 : p + 1;
        vals.push(this.tuple(f, p, f.m[p] + 1, n, env));
        p = f.m[p] + 1;
        if (f.id(p) !== 'else') return union(vals);
      }
    }
    let z = s;
    while (z < e && !f.is(z, '(')) z++;
    const g = f.m[z] === e - 1 && this.fn(f, f.id(z - 1));
    if (g && g.fn.ret && g.f.is(g.fn.ret[0], '(')) {
      const t = g.f.args(g.fn.ret[0])[n];
      if (NUMERIC.has(g.f.text(t[0], t[1]))) return NUM;
    }
    const c = f.id(s) && f.is(s + 1, '(') && this.local(f, s, f.id(s));
    if (c && c.closure) {
      const a = f.args(s + 1), inner = {};
      c.params.forEach((p, i) => p.names.forEach((x) => { inner[x] = () => this.eval(f, a[i][0], a[i][1], env); }));
      return this.tuple(f, c.s, c.e, n, inner);
    }
    throw this.bad(f, s, `cannot follow ${f.text(s, e).slice(0, 60)}`);
  }
  // Every value given to a call like Refuse("...") or to a field like Refused { why: "..." }.
  given(file, call, field, inside) {
    const f = this.files[file], vals = [], fn = inside && this.fn(f, inside).fn;
    for (let i = fn ? fn.open : 0; i < (fn ? fn.close : f.t.length); i++) {
      if (f.id(i) !== call) continue;
      if (!field && f.is(i + 1, '(')) {
        const [s, e] = f.args(i + 1)[0] || [0, 0];
        if (s < e && (f.t[s].k === 'str' || f.is(s, '||') || /^[A-Z_]+$/.test(f.text(s, e)))) vals.push(this.eval(f, f.is(s, '||') ? s + 1 : s, e, null));
      }
      if (field && f.is(i + 1, '{')) {
        for (const [s, e] of f.args(i + 1)) {
          if (f.id(s) === field && f.is(s + 1, ':')) vals.push(this.eval(f, s + 2, e, null));
        }
      }
    }
    return union(vals);
  }
}
const uniq = (v) => v.filter((x, i) => v.indexOf(x) === i);
const union = (l) => uniq([].concat(...l.filter(Boolean)));
const pieces = (v) => { v = v.slice(); v.all = v.slice(0, 2); return v; };

// Values that come through a loop or a struct, and where their texts are.
const refusals = (r) => union([r.given('mount.rs', 'Refuse'), r.given('absorb.rs', 'Refuse')]);
const inTuple = (name, n) => (r) => {
  const { f, fn } = r.fn(r.files['doctor.rs'], name);
  return r.guard(name + n, () => r.tuple(f, fn.open, fn.close + 1, n, null));
};
const bound = (file, name, local) => (r) => {
  const { f, fn } = r.fn(r.files[file], name);
  return r.ident(f, fn.close - 1, local, null);
};
const LINKS = {
  'reconcile_plan_and_live:e': (r) => bound('doctor.rs', 'reconcile_plan_and_live', 'extra')(r).filter(Boolean),
  'run_absorb:from': bound('absorb.rs', 'skip_list', 'from'),
  'mount_reason:from': bound('absorb.rs', 'skip_list', 'from'),
  'mount_findings:check': inTuple('mount_reason', 1),
  'mount_findings:why': inTuple('mount_reason', 2),
  'absorb_refusal()': (r) => r.given('mount.rs', 'Some', null, 'absorb_refusal'),
  'path_is_representable()': (r) => r.given('mount.rs', 'Err', null, 'path_is_representable'),
  'apk_scope_blocks()': (r) => r.call(r.files['absorb.rs'], 0, 'apk_blocks', [], null).filter(Boolean),
  'serves_nothing()': (r) => union([LINKS['absorb_refusal()'](r), LINKS['path_is_representable()'](r),
    r.given('absorb.rs', 'Some', null, 'serves_nothing'), r.given('absorb.rs', 'then', null, 'serves_nothing')]),
  'mount_reason:why': (r) => union([r.given('absorb.rs', 'Leaking'), refusals(r)]),
  'run_absorb:why': (r) => union([r.given('absorb.rs', 'Leaking'), refusals(r)]),
  'plan_checks:r.why': (r) => union([r.given('mount.rs', 'Refused', 'why'), refusals(r)]),
  'elsewhere_findings:left': (r) => union([r.constant(r.files['absorb.rs'], 0, 'APP_MOUNT_LEFT'),
    r.constant(r.files['doctor.rs'], r.fn(r.files['doctor.rs'], 'elsewhere_findings').fn.open + 1, 'OFF')]),
  'ghost_sample_findings:r': (r) => r.call(r.files['audit.rs'], 0, 'probe_blocked_reason', [], null),
  'park_reason:r': (r) => [...fs.readFileSync(path.join(r.root, 'module/lib.sh'), 'utf8').matchAll(/echo "reason=(.*)"$/gm)]
    .map((m) => m[1].replace(/\$\(\([^)]*\)+/g, '3').replace(/\$\{?(?:COUNT|GUARD_MAX|NM_SOFT_LOOP_MAX)(?::-\d)?\}?/g, '3')
      .replace('start_count=$1', 'start_count=3').replace(/\$\w+/g, '/data/adb/demo_x')),
};

// { names, meanings, fixes, owners, lines, quiet, errors }: each text as [where, text].
function findings(root) {
  const r = new Reader(root);
  const out = { names: [], meanings: [], fixes: [], owners: [], lines: [], quiet: 0, stderr: 0, errors: [] };
  const take = (list, f, at, run) => {
    const where = `src/${f.name}:${f.t[at].line}`;
    try {
      const got = run().map((v) => v.trim()).filter(Boolean);
      if (!got.length && list !== out.fixes) throw new Unread('it reads as empty');
      for (const v of got) list.push([where, v]);
    } catch (e) {
      if (!(e instanceof Unread)) throw e;
      out.errors.push(`${where}: cannot read this text (${e.message})`);
    }
  };
  const levels = (f, s, e) => { const v = []; for (let i = s; i < e; i++) if (/^(Level|Verdict)$/.test(f.id(i) || '') && f.is(i + 1, '::')) v.push(f.id(i + 2)); return v; };
  const quiet = (v) => v.length > 0 && v.every((x) => QUIET_LEVELS.has(x));
  for (const [n, f] of Object.entries(r.files)) {
    for (let i = 0; i < f.t.length; i++) {
      const id = f.id(i);
      const verdict = ['chk', 'mk', 'new'].includes(id) || (id && (SHOWN[id] || QUIET[id]));
      if (verdict && f.is(i + 1, '(') && f.id(i - 1) !== 'fn' && !f.is(i - 1, '.') &&
          (id !== 'new' || f.text(i - 2, i) === 'Check::')) {
        const a = f.args(i + 1), fn = f.fnAt(i);
        if (a.length < 2) {
          const local = fn && f.text(fn.open, i).includes('let ' + id + '=|');
          if (!local) out.errors.push(`src/${n}:${f.t[i].line}: ${id}() without a text`);
          continue;
        }
        if (fn && fn.params.some((p) => p.names.includes('name')) && f.text(...a[id === 'new' ? 2 : 0]) === 'name' &&
            ['chk', 'pass', 'fail', 'soft', 'na', 'unmeasured', 'reboot'].includes(fn.name)) continue;
        // health.rs's own mk() and doctor.rs's to_checks(): their callers are read instead.
        if (id === 'new' && /^(name|x\.check)$/.test(f.text(...a[2]))) continue;
        if (QUIET[id] || (!SHOWN[id] && quiet(levels(f, i + 1, f.m[i + 1])))) { out.quiet++; continue; }
        const x = a[id === 'new' ? 2 : 0];
        take(out.names, f, i, () => r.eval(f, x[0], x[1], null));
      }
      if (id === 'meaning' && f.is(i - 1, '.') && f.is(i + 1, '(')) {
        if (f.text(...(f.args(i + 1)[0])) === 'x.detail') continue;
        // Back over .oracle(...).owner(...) to the call that made the row.
        let p = i - 1;
        while (f.is(p, '.') && f.is(p - 1, ')')) { p = f.m[p - 1] - 1; if (f.is(p - 1, '.')) p--; else break; }
        const base = f.id(p);
        if (f.is(p + 1, '(') && (QUIET[base] || (/^(chk|mk|new)$/.test(base) && quiet(levels(f, p + 1, f.m[p + 1]))))) { out.quiet++; continue; }
        const x = f.args(i + 1)[0];
        take(out.meanings, f, i, () => r.eval(f, x[0], x[1], null));
      }
      if (id === 'owner' && f.is(i - 1, '.') && f.is(i + 1, '(') && !f.is(i - 2, 'c')) {
        const x = f.args(i + 1)[0];
        take(out.owners, f, i, () => r.eval(f, x[0], x[1], null));
      }
      if ((id === 'Check' && f.is(i + 1, '{') && !/^(struct|impl|for)$/.test(f.id(i - 1) || '') &&
           !f.is(i - 1, '->') && !f.is(i - 1, '::') && (f.fnAt(i) || {}).name !== 'new' && /\bmeaning\b|\.\./.test(f.text(i, f.m[i + 1]))) ||
          (/^(meaning|detail|check|confirm|label)$/.test(id || '') && f.is(i - 1, '.') && f.id(i - 2) !== 'self' && /^\+?=$/.test(f.t[i + 1].v))) {
        out.errors.push(`src/${n}:${f.t[i].line}: a row filled in field by field, which this cannot follow`);
      }
      if ((id === 'Finding' || id === 'Fix') && f.is(i + 1, '{') && !/^(struct|impl|for)$/.test(f.id(i - 1) || '') && !f.is(i - 1, '->')) {
        const fields = {};
        for (const [s, e] of f.args(i + 1)) fields[f.id(s)] = f.is(s + 1, ':') ? [s + 2, e] : [s, e];
        if (id === 'Finding') {
          if (!fields.check || !fields.detail || !fields.level) { out.errors.push(`src/${n}:${f.t[i].line}: a Finding without check, detail or level`); continue; }
          if (quiet(levels(f, ...fields.level))) { out.quiet++; continue; }
          take(out.names, f, i, () => r.eval(f, ...fields.check, null));
          take(out.meanings, f, i, () => r.eval(f, ...fields.detail, null));
        } else {
          take(out.fixes, f, i, () => r.eval(f, ...fields.label, null));
          take(out.fixes, f, i, () => {
            const ask = r.eval(f, ...fields.confirm, null);
            return ask.some(Boolean) ? ask.concat(r.eval(f, ...fields.label, null).map((l) => l + '?')) : ask;
          });
        }
      }
    }
  }
  // What `nomount absorb` prints, which Scan and Take over show line by line.
  const f = r.files['absorb.rs'];
  for (let i = 0; i < f.t.length; i++) {
    if (!/^e?println$/.test(f.id(i) || '') || !f.is(i + 1, '!')) continue;
    const a = f.args(i + 2);
    if (f.id(i) === 'eprintln' && !/^nomount: (LEAK|deferring) /.test(f.t[a[0][0]].v)) { out.stderr++; continue; }
    take(out.lines, f, i, () => r.format(f, a, null));
  }
  return out;
}

module.exports = { findings };
if (require.main === module) {
  const x = findings(process.argv[2] || path.join(__dirname, '..'));
  for (const k of ['names', 'meanings', 'fixes', 'owners', 'lines']) for (const [w, s] of x[k]) console.log(k + '\t' + w + '\t' + s.replace(/\n/g, '\\n'));
  for (const e of x.errors) console.log('ERROR\t' + e);
  console.log(`quiet ${x.quiet}, stderr ${x.stderr}`);
}
