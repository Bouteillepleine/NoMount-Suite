#!/usr/bin/env node
// Runs the page's own exec() against a real shell, through a manager's spawn and exec.
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const cp = require('child_process');
const os = require('os');

const src = fs.readFileSync(path.join(__dirname, '..', 'module', 'webroot', 'js', '00-core.js'), 'utf8')
  .replace(/\/system\/bin\/(base64|sed)/g, '$1');
const SH = process.env.SH_UNDER_TEST || 'sh';
let bad = 0;
process.on('beforeExit', () => { console.log('FAIL a test never finished'); process.exit(1); });
function check(what, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) bad++;
  console.log((ok ? 'ok   ' : 'FAIL ') + what + (ok ? '' : ': got ' + JSON.stringify(got) + ', want ' + JSON.stringify(want)));
}

function page(opt) {
  const seen = { spawn: 0, exec: 0, live: 0, most: 0 };
  const el = new Proxy(function () {}, { get: (_t, p) => (p === Symbol.toPrimitive ? () => '' : el), set: () => true, apply: () => el });
  const w = {};
  const call = (f) => setImmediate(() => { try { f(); } catch (e) { seen.threw = String(e); } });
  w.ksu = {
    exec(cmd, _o, name) {
      seen.exec++;
      const r = cp.spawnSync(SH, ['-c', cmd], { encoding: 'utf8' });
      call(() => w[name](r.status, r.stdout.replace(/\n$/, ''), r.stderr.replace(/\n$/, '')));
    },
  };
  if (opt.spawn) w.ksu.spawn = opt.spawn === true ? function (cmd, args, _o, name) {
    seen.spawn++;
    seen.most = Math.max(seen.most, ++seen.live);
    // As libsu: the shell reads its commands from stdin, and hands back whole lines.
    const p = cp.spawn(SH, []);
    let buf = '';
    p.stdout.setEncoding('utf8');
    p.stdout.on('data', (d) => {
      buf += d;
      const l = buf.split('\n');
      buf = l.pop();
      l.forEach((x) => { const y = seen.cut ? seen.cut(x) : x; const f = () => call(() => w[name].stdout.emit('data', y)); if (seen.early) setTimeout(f, 200); else f(); });
    });
    p.on('close', (c) => { seen.live--; if (!seen.mute) call(() => { seen.exits = (seen.exits || 0) + 1; w[name].emit('exit', c); }); });
    p.stdin.end(cmd + ' ' + JSON.parse(args).join(' ') + '\nexit $?\n');
  } : opt.spawn;
  const box = { window: w, document: { getElementById: () => el, querySelector: () => el, querySelectorAll: () => [],
    addEventListener() {}, documentElement: el, body: el, createElement: () => el },
    console, setTimeout, clearTimeout, TextDecoder, atob, Uint8Array, localStorage: el, sessionStorage: el, navigator: {} };
  vm.createContext(box);
  let code = src;
  if (opt.probeMs) code = code.replace(/SPAWN_PROBE_MS = \d+/, 'SPAWN_PROBE_MS = ' + opt.probeMs);
  if (opt.execMs) code = code.replace(/EXEC_TIMEOUT_MS = \d+/, 'EXEC_TIMEOUT_MS = ' + opt.execMs);
  vm.runInContext(code + '\n;window.__exec = exec; window.__READ = READ; window.__nm = NM_READ;', box);
  return { exec: (c) => w.__exec(c, w.__READ), write: (c) => w.__exec(c), isRead: (a) => w.__nm.test(a), seen, w };
}

const CASES = [
  ['output and exit code', 'echo a; echo b; exit 7', { errno: 7, stdout: 'a\nb', stderr: '' }],
  ['stderr is kept apart', 'echo out; echo err >&2; false', { errno: 1, stdout: 'out', stderr: 'err' }],
  ['no newline at the end', "printf x; printf 'y 5' >&2", { errno: 0, stdout: 'x', stderr: 'y 5' }],
  ['quotes, percent and tabs', "printf '%s\\n' '%22);alert(1)//' '\"\\t'", { errno: 0, stdout: '%22);alert(1)//\n"\\t', stderr: '' }],
  ['names in Chinese', "echo '隐藏 é'", { errno: 0, stdout: '隐藏 é', stderr: '' }],
  ['a line that looks like ours', 'echo =AAAA; echo; echo z', { errno: 0, stdout: '=AAAA\n\nz', stderr: '' }],
  ['a command that reads stdin', 'cat; echo done', { errno: 0, stdout: 'done', stderr: '' }],
  ['a case in a subshell', 'case a in a) echo "$(echo 1)";; esac', { errno: 0, stdout: '1', stderr: '' }],
  ['a here document', 'cat <<EOF\nhi\nEOF', { errno: 0, stdout: 'hi', stderr: '' }],
  ['nothing at all', 'true', { errno: 0, stdout: '', stderr: '' }],
];

(async () => {
  for (const spawn of [true, undefined]) {
    const p = page({ spawn });
    const how = spawn ? 'spawn' : 'exec';
    const got = await Promise.all(CASES.map((c) => p.exec(c[1])));
    // The plain path hands stdin and stray newlines over as the manager does.
    CASES.forEach((c, i) => { if (spawn || !/stdin/.test(c[0])) check(how + ': ' + c[0], got[i], c[2]); });
    if (spawn) {
      check('spawn: exec is not used', p.seen.exec, 0);
      await new Promise((r) => setTimeout(r, 200));
      check('spawn: a late exit throws nothing', [p.seen.exits > 0, p.seen.threw], [true, undefined]);
      check('spawn: ten commands share shells', p.seen.spawn <= 3, true);
      const big = await p.exec('i=0; while [ $i -lt 20000 ]; do echo "line $i 隐"; i=$((i+1)); done');
      check('spawn: a long output is whole', [big.stdout.split('\n').length, big.stdout.endsWith('line 19999 隐')], [20000, true]);
      const order = [], f = path.join(os.tmpdir(), 'webui-exec-' + process.pid);
      const log = (r) => order.push(r.stdout);
      await Promise.all([p.exec('sleep 0.2; echo 1').then(log), p.write(`echo 2; echo x >> ${f}`).then(log),
        p.exec(`echo 3; cat ${f}`).then(log)]);
      check('a write between two reads keeps its place', order, ['1', '2', '3\nx']);
      check('  and goes through exec', p.seen.exec > 0, true);
      fs.unlinkSync(f);
    }
  }
  let p = page({ spawn() { throw new Error('no'); } });
  check('a spawn that throws: exec is used', (await p.exec('echo a')).stdout, 'a');
  p = page({ spawn() {}, probeMs: 100 });
  check('a spawn that never answers: exec is used', (await p.exec('echo a')).stdout, 'a');
  p = page({ spawn: true, execMs: 400 });
  await p.exec('true');
  const slow = p.exec('sleep 1.5'), next = p.exec('echo late');
  check('a command that hangs times out', /^timed out/.test((await slow).stderr), true);
  check('  so does one waiting behind it in that shell', (await next).errno, -1);
  check('  and the next one runs', (await p.exec('echo a')).stdout, 'a');
  // A manager that loses output: an error, never an empty answer.
  const data = (d) => /^[^=~]/.test(d);
  for (const [what, cut] of [['its header', (d) => (d[0] === '=' ? '' : d)], ['its end', (d) => (d[0] === '~' ? '' : d)],
    ['a command\'s output', (d) => (data(d) ? '' : d)], ['half of the output', (d) => (data(d) ? d.slice(0, 4) : d)]]) {
    p = page({ spawn: true });
    await p.exec('true');
    p.seen.cut = cut;
    const f = path.join(os.tmpdir(), 'webui-exec-' + process.pid);
    const r = await p.exec(`echo a secret list; echo x >> ${f}`);
    check('losing ' + what + ' is an error', [r.errno, r.stdout], [-1, '']);
    check('  and the command is not run again', fs.readFileSync(f, 'utf8'), 'x\n');
    fs.unlinkSync(f);
  }
  p = page({ spawn: true });
  await p.exec('true');
  let n = 0;
  p.seen.cut = (d) => (data(d) && ++n > 2 && n < 7 ? '' : d);
  check('losing four lines in the middle is an error', (await p.exec("printf '%400000s' x")).errno, -1);
  for (const [what, lost] of [['a whole answer', /^[=~]1/], ['the end of an answer', /^~1/], ['the start of one', /^=1/]]) {
    p = page({ spawn: true });
    await p.exec('true');
    p.seen.cut = (d) => (lost.test(d) ? '' : d);
    const got = await Promise.all(['a', 'b', 'c'].map((c) => p.exec('echo ' + c)));
    check('losing ' + what + ' does not shift the others', got.map((r) => r.errno + r.stdout), ['0a', '-1', '0c']);
  }
  p = page({ spawn: true, execMs: 4000 });
  p.seen.mute = true;
  const t0 = Date.now();
  for (let i = 0; i < 3; i++) await p.exec('echo ' + i);
  check('a manager that never says exit does not hold the queue', Date.now() - t0 < 2000, true);
  check('  and spawn is used', p.seen.exec, 0);
  p = page({ spawn: true });
  p.seen.early = true;
  check('an exit that arrives before the output', (await p.exec('echo a')).stdout, 'a');
  for (const a of ['uid list', 'uid ksu', 'check --json --write', 'absorb --dry-run']) check('read: ' + a, p.isRead(a), true);
  for (const a of ['uid preset detectors --globs', "uid ksu 'on'", 'uid apply', "uid pause 'a.b'", 'reload', 'absorb', 'vfs clear', "uid list; rm x"]) check('not a read: ' + a, p.isRead(a), false);
  console.log(bad ? '\n' + bad + ' failed' : '\nall passed');
  process.exit(bad ? 1 : 0);
})();
