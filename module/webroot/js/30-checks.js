  "use strict";

  let CHECK = null;

  // Every spelling of a hidden appid that any producer emits. Keep in step with
  // `hidden_uid_label` in src/audit.rs AND src/doctor.rs.
  function redactUids(s) {
    return String(s == null ? "" : s)
      .replace(/uid \d+ \(hidden\)/g, "uid <redacted> (hidden)")
      .replace(/hidden uid \d+/g, "hidden uid <redacted>");
  }
  // A tombstone line names the crashed process, which can be an app on the hide list, and
  // its abort message can name one by path. Keep in step with APP_PATH_ROOTS in src/health.rs.
  function redactIncident(s) {
    return redactUids(s).replace(/(>>> |name: |hint=)([\w]+(?:\.[\w]+)+)(?=[: ])/g, (m, a, n) =>
      /^(com\.android|android)\./.test(n) ? m : a + "<app>")
      .replace(/(\/data\/(?:app|data|user|user_de)\/|\/Android\/(?:data|obb)\/)[^\s(),']*/g,
        "$1<redacted>");
  }

  // boot.log quotes the hide list's own output, so every dotted name goes, not only the
  // shapes an incident uses. Export withholds the whole file for the same reason.
  function redactBootLog(s) {
    return redactIncident(s).replace(/\b[A-Za-z]\w*(?:\.[A-Za-z]\w*)+\b/g, function (n) {
      return /^(com\.android|android|ro|sys|persist|vendor|init)\./.test(n) ||
        /\.(log|prop|sh|ko|list|json|conf|txt|xml|so|apk|zip|ts|cache|rc|img|bak|prev)$/.test(n)
        ? n : "<app>";
    });
  }

  async function showBootLog() {
    showTab("diag", $("nb-diag"));
    expandCard("cardChecks");
    $("devtools").open = true;
    const box = $("bootlogbox"), out = $("bootlogout");
    out.textContent = "Reading...";
    box.classList.remove("u-hide");
    const r = await exec("/system/bin/tail -n 200 /data/adb/nomount/boot.log", READ);
    out.textContent = r.errno === 0 && (r.stdout || "").trim() ? r.stdout
      : "boot.log could not be read" + ((r.stderr || "").trim() ? ": " + r.stderr.trim() : "");
    try { box.scrollIntoView({ block: "start", behavior: "smooth" }); } catch (e) {}
  }
  async function copyBootLog() {
    const t = ($("bootlogout").textContent || "").trim();
    if (!t) return;
    try {
      await navigator.clipboard.writeText(redactBootLog(t));
      toast("Boot log copied, app names left out.");
    } catch (e) {
      toast("Clipboard unavailable. Long-press the log to select it.");
    }
  }

  function parseJson(r) {
    const raw = (r.stdout || "").trim();
    if (!raw) return null;
    try { return JSON.parse(raw); } catch (e) {}
    const a = raw.indexOf("{"), b = raw.lastIndexOf("}");
    if (a < 0 || b <= a) return null;
    try { return JSON.parse(raw.slice(a, b + 1)); } catch (e) { return null; }
  }

  function ranSection(r, s) {
    if (!r) return false;
    if (r.sections && r.sections.length) return r.sections.indexOf(s) >= 0;
    return !!(r.checks || []).some(function (c) { return c.section === s; });
  }

  // Did this report actually measure anything? "No findings" and "no checks" are not the
  // same answer, and only one of them is clean. Mirrors paintModuleMetric in 40-rules.js.
  function measuredReport(r) {
    return !!(r && Array.isArray(r.checks) && r.checks.length && r.summary);
  }
  // Made in another boot. An unknown boot on either side is not a mismatch.
  function otherBoot(r) {
    return !!(r && r.boot && BOOT_ID && r.boot !== BOOT_ID);
  }
  // A report the hero may call clean: measured, complete, with the device checks run and
  // none of them left unmeasured.
  function reportSettled(r) {
    if (!measuredReport(r) || !ranSection(r, "device") || otherBoot(r)) return false;
    return r.summary.complete !== false && !((r.summary.unmeasured || 0) > 0);
  }

  // Accepted rows are still true, so what the page says about the device counts them too.
  function allRows(r) { return ((r && r.checks) || []).concat((r && r.accepted_rows) || []); }
  function acceptedCount(r) {
    return ((r && r.accepted_rows) || []).length || (r && r.summary && r.summary.accepted) || 0;
  }
  function findCheck(r, id) {
    const cs = allRows(r);
    for (var i = 0; i < cs.length; i++) if (cs[i].id === id) return cs[i];
    return null;
  }
  function checkById(id) { return findCheck(CHECK, id); }

  // Down only when something measured it down. This page's own read failing for SELinux,
  // a timeout or a missing bridge says nothing about the engine, and a live read beats a
  // cached report that once said engine: null.
  function engineDown(r) {
    // A paused boot does not load an engine module, so the pause is the reason to show.
    if (GUARD_TRIPPED === true && GUARD_PAUSED) return false;
    if (ENGINE_STATE === "absent" || ENGINE_STATE === "unreachable") return true;
    if (ENGINE_STATE === "live" || ENGINE_STATE === "refused") return false;
    return !!r && ranSection(r, "device") && r.engine === null;
  }
  function guardTripped(r) {
    if (GUARD_TRIPPED !== null) return GUARD_TRIPPED;
    const g = findCheck(r, "boot-guard-armed");
    return !!g && g.verdict === "fail";
  }

  // One ordered scale, with the CLI's and the copied report's own word beside each.
  const VERDICT_LABEL = {
    fail: "Needs action · FAIL",
    reboot: "Reboot to finish · REBOOT",
    warn: "Check this · WARN",
    unmeasured: "Not measured · UNMEASURED",
    note: "Info · NOTE",
  };
  function verdictLabel(c) {
    return VERDICT_LABEL[c.verdict] || String(c.verdict || "").toUpperCase();
  }
  // Only a finding that carries an oracle - a named way an app would actually observe it - may
  // claim a detector can see it. Half the warn findings are not visibility problems at all
  // ("module content not served", "planned rule not live", "target claimed twice"), and
  // stamping them all with the detector line told the user they were exposed by something no
  // app can look at, directly above evidence saying the files are served by nothing.
  function detectorSees(c) {
    return (c.verdict === "warn" || c.verdict === "fail") && !!c.oracle;
  }
  function isAttention(v) { return v === "fail" || v === "reboot" || v === "warn"; }

  // How many findings the last check left open. Returns 0 when nothing has been checked, so a
  // device with no report reads as "no news", never as "N things wrong".
  function checkAttention() {
    const s = CHECK && CHECK.summary;
    if (!s) return 0;
    return (s.open_failures || 0) + (s.warn || 0);
  }
  function isShown(v) { return isAttention(v) || v === "unmeasured"; }

  function auAge(ts) {
    if (!ts) return "";
    const secs = Math.max(0, Math.floor(Date.now() / 1000) - ts);
    if (secs < 90) return "just now";
    const mins = Math.round(secs / 60);
    if (mins < 90) return mins + " min ago";
    const hrs = Math.round(mins / 60);
    if (hrs < 36) return hrs + "h ago";
    return Math.round(hrs / 24) + "d ago";
  }

  function paintHealthLine(r) {
    const el = $("healthline"), dot = $("hlDot"), txt = $("hlTxt");
    if (!el) return;
    el.classList.remove("attn", "down");
    // engineDown() and guardTripped() answer from ENGINE_LIVE/GUARD_TRIPPED without needing a
    // report, so they are asked first. Testing !r first told the one user who most needs an
    // answer - the kernel has no engine, so no check can ever produce a report - that they had
    // simply not run a check yet, and sent them to press a button that does not exist.
    if (engineDown(r) || guardTripped(r)) {
      el.classList.add("attn", "down");
      dot.className = "hl-dot info";
      txt.innerHTML = engineDown(r)
        ? "<b>The engine isn’t running</b> <span class=\"age\">· nothing is being injected</span>"
        : GUARD_PAUSED ? "<b>Paused by you</b>"
        : "<b>The bootloop guard tripped</b> <span class=\"age\">· the Suite disabled itself</span>";
      return;
    }
    if ((!r || !r.summary) && CHECK_RUNNING) {
      dot.className = "hl-dot";
      txt.innerHTML = "<b>Checking now</b>";
      return;
    }
    if (!r || !r.summary) {
      dot.className = "hl-dot";
      txt.innerHTML = "<b>Not checked yet</b> <span class=\"age\">· tap to run a check</span>";
      return;
    }
    const s = r.summary;
    const attn = (s.open_failures || 0) + (s.warn || 0);
    const unm = s.unmeasured || 0;
    // A background re-check can swap the verdict a minute later; say one is running.
    const again = CHECK_RUNNING ? " · re-checking…" : "";
    const old = otherBoot(r);
    const age = old ? ' <span class="age">· last checked before this boot' + again + "</span>"
      : r.ts ? ' <span class="age">· checked ' + esc(auAge(r.ts)) + again + "</span>" : "";
    if (attn > 0) {
      dot.className = "hl-dot info";
      txt.innerHTML = "<b>" + attn + (attn > 1 ? " findings" : " finding") +
                      " worth reading</b>" + age;
    } else if (old) {
      dot.className = "hl-dot";
      txt.innerHTML = "<b>Not checked since the reboot</b>" + (again ? ' <span class="age">' + again + "</span>" : "");
    } else if (!ranSection(r, "device")) {
      // Grey, not blue: blue is a finding; this is a gap in what was measured.
      dot.className = "hl-dot";
      txt.innerHTML = "<b>Only your plan was checked</b> " +
                      "<span class=\"age\">· tap to check the device too</span>";
    } else if (unm > 0 || s.complete === false) {
      dot.className = "hl-dot";
      txt.innerHTML = "<b>Not fully checked yet</b> <span class=\"age\">· " +
                      (unm || 1) + (unm === 1 ? " check" : " checks") +
                      " had nothing to look at</span>";
    } else {
      dot.className = "hl-dot ok";
      const okd = acceptedCount(r);
      txt.innerHTML = "<b>Nothing found</b>" + (okd ? ' <span class="age">· ' + okd + " accepted</span>" : "") + age;
    }
    el.classList.remove("u-hide");
  }

  let CHECK_RUNNING = null;
  // The pass to run after this one, for a change it did not see.
  let CHECK_AGAIN = null;
  // Bumped by every action that changes what a check would find.
  let DIRTY_GEN = 0, CHECK_PASS_GEN = -1;
  const FRESH_KEY = "nm_check_state";
  function markDirty() {
    DIRTY_GEN++;
    try { localStorage.removeItem(FRESH_KEY); } catch (e) {}
  }
  async function runCheck(btn) {
    const done = busy(btn, "Checking...");
    // The check in flight answers this tap too, unless something changed after it started.
    if (CHECK_RUNNING) { if (CHECK_PASS_GEN !== DIRTY_GEN) CHECK_AGAIN = checkPass; }
    else CHECK_RUNNING = checkLoop(checkPass);
    paintHeroDot();
    try { await CHECK_RUNNING; } finally { done(); renderCheck(CHECK); paintHeroDot(); }
  }
  async function checkLoop(pass) {
    try {
      do {
        CHECK_AGAIN = null;
        CHECK_PASS_GEN = DIRTY_GEN;
        await pass();
        pass = CHECK_AGAIN;
      } while (pass);
    } finally { CHECK_RUNNING = null; CHECK_AGAIN = null; }
  }
  // A check behind the scenes: the findings stay on screen until the new ones are in.
  async function recheck() {
    if (CHECK_RUNNING) {
      if (CHECK_PASS_GEN !== DIRTY_GEN && !CHECK_AGAIN) CHECK_AGAIN = autoPass;
      return;
    }
    CHECK_RUNNING = checkLoop(autoPass);
    renderCheck(CHECK);
    paintHeroDot();
    await CHECK_RUNNING;
    renderCheck(CHECK);
    paintHeroDot();
  }
  // This pane's exec is a root shell spawned by an app, so it inherits that app's seccomp
  // filter - and the filter denies setgroups, which the four checks that take on an app's
  // uid cannot do without. Run in here, they measure nothing and leave one SIGSYS
  // tombstone each, and a tap replaced a clean report with "not fully measured (4
  // checks)". service.sh leaves a watcher running under init with no filter: ask that,
  // and only fall back to running the check in here when it is not alive.
  const CHECK_REQ = "/data/adb/nomount/request/check";
  const CHECK_CACHE = "/data/adb/nomount/audit.json";
  // checkwatch.sh runs the check under `nmto 90`, so anything under 90s of waiting gives
  // up on a watcher that is still working and falls back to running the check in THIS
  // page's shell -- which carries the manager app's seccomp filter, cannot drop uid, and
  // leaves a SIGSYS tombstone per probe. 20s did exactly that on a slow device. Wait past
  // the watcher's own budget instead, so the fallback only fires when it really died.
  // A request that finds a check running waits for that one and then a rerun, so the budget
  // covers two. A watcher that is not consuming requests is still caught within ~5 s below.
  // 0.5 s while the request may still be pending, then backing off to 2 s.
  const CHECK_WAIT_BUDGET_MS = 190000;
  function checkWaitMs(i) { return i < 10 ? 500 : i < 30 ? 1000 : 2000; }

  // Absolute toybox paths, not bare names: this pane's exec environment is the one whose
  // missing PATH made `su 2000 -c stat` exit 127 and report the canary as unmeasurable.
  // A bare `cat` here would fail the same way and silently disable the watcher path.
  async function watcherAlive() {
    const r = await exec('p=$(/system/bin/cat /data/adb/nomount/.checkwatch.pid 2>/dev/null); ' +
                         'case "$p" in ""|*[!0-9]*) exit 0 ;; esac; [ -d /proc/$p ] && echo 1', READ);
    return (r.stdout || "").trim() === "1";
  }
  // Whether a report's check began at or after a moment in ms. started_ms tells a request and
  // a check start within one second apart; a report without it falls back to seconds.
  function startedAfter(rep, ms) {
    if (!rep) return false;
    if (typeof rep.started_ms === "number") return rep.started_ms >= ms;
    return typeof rep.ts === "number" && rep.ts >= Math.floor(ms / 1000);
  }
  async function readCheckCache() {
    return parseJson(await exec("/system/bin/cat " + CHECK_CACHE + " 2>/dev/null", READ));
  }
  async function checkViaWatcher() {
    if (!(await watcherAlive())) return null;
    // The floor is the moment we ASKED, not the previous report's timestamp. Baselining
    // off the file meant a torn read -- the engine rewrites it, and a half-written file
    // parses as null -- degraded the floor to 0, after which any complete-but-old report
    // satisfied "newer" and was handed back as the answer to a request just made. The
    // page then showed a stale verdict under "Checked just now". Same clock on both
    // sides: the report's started_ms and ts are epoch time, as refreshStatus already assumes.
    const asked = Date.now();
    // Remove before creating. `touch` on an EXISTING request raises only IN_ATTRIB, which
    // the watcher's `cn` mask does not carry -- service.sh documents the same trap and
    // clears this directory at boot because of it -- so one request left behind by a
    // watcher that could not exec its handler swallowed every later request for the rest
    // of the boot, invisibly: touch exits 0 either way and the loop's only exit was
    // exhaustion, 100s of spinner per tap.
    if ((await exec("/system/bin/rm -f " + CHECK_REQ + " /data/adb/nomount/request/declined; " +
                    "/system/bin/touch " + CHECK_REQ)).errno !== 0) {
      return null;
    }
    for (let i = 0, waited = 0; waited < CHECK_WAIT_BUDGET_MS; i++) {
      const ms = checkWaitMs(i);
      waited += ms;
      await new Promise((r) => setTimeout(r, ms));
      const rep = await readCheckCache();
      if (startedAfter(rep, asked) && ranSection(rep, "device")) {
        return rep;
      }
      // checkwatch.sh removes the request as its first act, well before it starts the
      // check, so a request still on disk after ~5s means nothing is consuming requests.
      // One it consumed and refused leaves `declined` instead. Either way the caller falls
      // back now, not at the end of the budget.
      if (i < 10) {
        const st = ((await exec("[ -e " + CHECK_REQ + " ] && echo pending; " +
          "/system/bin/cat /data/adb/nomount/request/declined 2>/dev/null", READ)).stdout || "").trim();
        if (st && st !== "pending") return null;
        if (i === 9 && st === "pending") return null;
      }
    }
    return null;
  }
  // The report to display, preferring one that could actually measure.
  // NOT the button handler: that is runCheck(btn) above, which owns the spinner and the
  // single-flight guard. Naming both runCheck shadowed the handler, so every Check button
  // called this one and threw its report away.
  async function fetchCheckReport() {
    const viaWatcher = await checkViaWatcher();
    if (viaWatcher) return viaWatcher;
    const r0 = await nm("check --json --write");
    const rep = parseJson(r0);
    if (!rep) return { error: ((r0.stderr || "").trim().split("\n")[0]) || "no output" };
    // This run could not measure and so left a better report on disk: show that one. Its
    // own ts drives the age line, which then says when it was measured rather than now.
    if (rep.cache_kept_ts) return (await readCheckCache()) || rep;
    return rep;
  }

  // Everything a check reads that can change within a boot, as one hash: the engine's rules,
  // hidden uids and cloaks, the mount table, the module set, and the Suite's own state files
  // (not the report, its logs or its locks). null when it could not be taken.
  async function stateStamp() {
    const bin = await nmc();
    const r = await exec("export PATH=/system/bin:/system/xbin:/vendor/bin; N=/data/adb/nomount; { " +
      "cat /proc/sys/kernel/random/boot_id; " +
      `${shq(bin)} list; ${shq(bin)} l u; ${shq(bin)} l g; ${shq(bin)} l p; ` +
      "cat /proc/self/mountinfo; " +
      "ls -d /data/adb/modules/* /data/adb/modules/*/disable /data/adb/modules/*/remove " +
      "/data/adb/modules/*/skip_mount /data/adb/modules_update/*; " +
      'for f in $N/*; do case "${f##*/}" in audit.json*|health.txt*|boot.log*|kmsg*|*.new|*.lock|request|report) continue;; esac; ' +
      'stat -c "%n %s %Y" "$f"; done; } 2>&1 | md5sum', READ);
    const h = (r.stdout || "").trim().split(/\s+/)[0];
    return r.errno === 0 && /^[0-9a-f]{32}$/.test(h) ? h : null;
  }
  // A report this page asked for, kept with the state on both sides of it. A report that was
  // not made now, or a state that moved while it ran, is not remembered.
  async function fetchAndStamp() {
    const gen = DIRTY_GEN, t0 = Date.now();
    const before = await stateStamp();
    const rep = await fetchCheckReport();
    if (!rep || rep.error) return rep;
    const after = before ? await stateStamp() : null;
    try {
      if (before && before === after && gen === DIRTY_GEN && typeof rep.ts === "number" && startedAfter(rep, t0)) {
        localStorage.setItem(FRESH_KEY, JSON.stringify({ ts: rep.ts, fp: after }));
      } else {
        localStorage.removeItem(FRESH_KEY);
      }
    } catch (e) {}
    return rep;
  }

  async function checkPass() {
    $("findlist").innerHTML = '<div class="empty">Checking...</div>';
    const rep = await fetchAndStamp();
    // A new report outdates the last Absorb Scan as well.
    if (rep && !rep.error) { CHECK = takeReport(rep); forgetAbsorbScan(); }
    else toast("Check did not run: " + ((rep && rep.error) || "no output"), "bad");
    renderCheck(CHECK);
    refreshStealth(); refreshStatus().then(refreshRebootNotice); paintModuleMetric();
  }

  const CHECK_FRESH_SECS = 60, CHECK_SAME_STATE_SECS = 900;
  // Skip the automatic check for a report under a minute old, or for the last report this page
  // asked for, when it is complete, under 15 minutes old, and the device state hashes the same
  // as when it was made. Any doubt runs the check.
  async function cachedIsFresh() {
    if (!CHECK || typeof CHECK.ts !== "number" || !CHECK.ts || !ranSection(CHECK, "device")) return false;
    const age = Math.floor(Date.now() / 1000) - CHECK.ts;
    if (age < CHECK_FRESH_SECS) return true;
    if (age >= CHECK_SAME_STATE_SECS) return false;
    const s = CHECK.summary || {};
    if (s.complete === false || (s.unmeasured || 0) > 0) return false;
    let saved = null;
    try { saved = JSON.parse(localStorage.getItem(FRESH_KEY) || "null"); } catch (e) {}
    if (!saved || saved.ts !== CHECK.ts || !saved.fp) return false;
    const gen = DIRTY_GEN;
    const now = await stateStamp();
    return gen === DIRTY_GEN && now === saved.fp;
  }
  async function autoCheck() {
    if (CHECK_RUNNING) return;
    if (await cachedIsFresh()) return;
    await recheck();
  }
  async function autoPass() {
    try {
      const r = await fetchAndStamp();
      if (r && !r.error) {
        CHECK = takeReport(r); forgetAbsorbScan(); renderCheck(CHECK); refreshStealth();
        refreshStatus().then(refreshRebootNotice); paintModuleMetric();
      } else toast("Check did not run: " + ((r && r.error) || "no output"), "bad");
    } catch (e) {
    }
  }

  // Where the engine runs, from a report of this boot: "builtin", "module" or null. A kernel
  // flash makes the last boot's report wrong about the engine.
  let ENGINE_SRC = null;
  async function paintEngineNotice(r) {
    const boot = r && r.boot ? (await stealthProbe()).kv.bootid : null;
    if (r !== CHECK) return;
    const live = !!boot && r.boot === boot;
    ENGINE_SRC = live ? r.engine_source || null : null;
    const w = $("enginewarn");
    const c = live ? findCheck(r, "engine-build") : null;
    const m = c && c.verdict === "warn" && r.checks.indexOf(c) >= 0 &&
      /^engine build (\S+), built into the kernel; .*released with (\S+)$/.exec(c.evidence || "");
    w.hidden = !m;
    if (m) {
      w.innerHTML = "<b>Your kernel’s NoMount engine is older than this Suite</b> " +
        "<span>engine " + esc(m[1]) + ", this Suite has " + esc(m[2]) + "</span>. " +
        "<span>Hiding still works. Flash a newer NoMount kernel to get the engine fixes.</span>";
    }
    paintVersions();
  }

  // "This is fine for me" moves a finding to the accepted rows. A report made before the tap
  // does not know, so the row is moved in it until a newer one is in.
  const ROW_ID_RE = /^[A-Za-z0-9][\w.-]*$/;
  const ACCEPTS = new Map();
  function takeReport(r) {
    if (!measuredReport(r)) return r;
    ACCEPTS.forEach(function (a, id) {
      if (startedAfter(r, a.at)) { ACCEPTS.delete(id); return; }
      const from = a.on ? "checks" : "accepted_rows", to = a.on ? "accepted_rows" : "checks";
      const mine = function (c) { return c.id === id && (!a.on || c.verdict === "warn"); };
      const rows = (r[from] || []).filter(mine), n = a.on ? rows.length : -rows.length;
      if (!rows.length) return;
      r[from] = r[from].filter(function (c) { return !mine(c); });
      r[to] = (r[to] || []).concat(rows);
      r.summary.warn = (r.summary.warn || 0) - n;
      r.summary.accepted = (r.summary.accepted || 0) + n;
      r.verdict = "";
    });
    return r;
  }
  async function acceptRow(btn, id, undo) {
    if (!ROW_ID_RE.test(id || "")) return;
    const done = busy(btn);
    markDirty();
    const r = undo ? await nm("accept --undo " + shq(id)) : await nm("accept " + shq(id));
    done();
    if (r.errno !== 0) { toast(failText(r), "bad"); return; }
    ACCEPTS.set(id, { on: !undo, at: Date.now() });
    CHECK = takeReport(CHECK);
    renderCheck(CHECK);
    refreshStatus();
    if (undo) toast("Back in the findings", "ok");
    else toastUndo("Moved to Accepted", "ok", function () { acceptRow(null, id, true); });
    recheck();
  }

  async function loadCheckCache() {
    if (!BOOT_ID) {
      const id = ((await exec("/system/bin/cat /proc/sys/kernel/random/boot_id", READ)).stdout || "").trim();
      if (/^[0-9a-f-]{36}$/.test(id)) BOOT_ID = id;
    }
    CHECK = takeReport(await readCheckCache());
    renderCheck(CHECK);
  }

  function renderCheck(r) {
    const list = $("findlist"), chip = $("fchip"), sub = $("fsub"), age = $("auage");
    paintHealthLine(r);
    paintEngineNotice(r);
    paintAbsorbChip();
    // With the engine down there is no report to gate the button on, and one is most needed.
    $("auCopy").classList.toggle("u-hide", !((r || engineDown(r))));

    if (!r || !r.checks) {
      list.innerHTML = engineDown(r)
        ? '<div class="empty">The engine is not answering, so there is nothing to check yet. Use <b>Report a problem</b> to save the details in one file.</div>'
        : CHECK_RUNNING ? '<div class="empty">Checking...</div>'
        : '<div class="empty">Not checked yet. Press <b>Re-run</b>.</div>';
      chip.textContent = engineDown(r) ? "engine down" : CHECK_RUNNING ? "checking" : "not checked";
      chip.className = "chip info";
      age.classList.add("u-hide");
      return;
    }

    // fetchCheckReport does not set NM_REDACT_HIDE_LIST, so the raw report carries real appids. This
    // pane is the one users screenshot and paste into a bug report, and copyReport already
    // redacts on the way out - the same rule has to hold here.
    $("auditout").textContent = redactUids(JSON.stringify(r, null, 1));
    age.classList.remove("u-hide");
    age.textContent = "Checked " + (auAge(r.ts) || "now") + " · " +
      (r.sections && r.sections.length ? r.sections.join(" + ") : "unknown") +
      (r.verdict ? " · " + r.verdict : "");

    const rows = r.checks.filter(function (c) { return isShown(c.verdict); });
    const attention = rows.filter(function (c) { return isAttention(c.verdict); });
    const unmeasured = rows.filter(function (c) { return c.verdict === "unmeasured"; });
    const down = engineDown(r), accepted = acceptedCount(r);
    const was = $("accepted"), okd = r.accepted_rows || [];
    const okdHtml = !okd.length ? "" : '<details class="ndet" id="accepted"' + (was && was.open ? " open" : "") +
      "><summary>Accepted (" + okd.length + ")</summary>" +
      okd.map(function (c) { return checkRow(c, true); }).join("") + "</details>";

    if (down) { chip.textContent = "engine down"; chip.className = "chip info"; }
    else if (guardTripped(r)) { chip.textContent = GUARD_PAUSED ? "paused" : "guard tripped"; chip.className = "chip info"; }
    else if (attention.length) {
      chip.textContent = attention.length + (attention.length > 1 ? " findings" : " finding");
      chip.className = "chip info";
    }
    else if (otherBoot(r)) { chip.textContent = "before this boot"; chip.className = "chip"; }
    else if (!ranSection(r, "device")) { chip.textContent = "plan only"; chip.className = "chip"; }
    else if (unmeasured.length) { chip.textContent = unmeasured.length + " not measured"; chip.className = "chip"; }
    // A report with no checks at all, or no summary, has measured nothing - and this chip
    // is what shows while the card is collapsed. It used to fall through to "all clear"
    // because the ladder only ever looked at rows it had FILTERED OUT as uninteresting,
    // never at whether there were any to begin with. paintModuleMetric in 40-rules.js
    // already reasons this way; this ladder did not.
    else if (!measuredReport(r)) { chip.textContent = "not measured"; chip.className = "chip"; }
    else { chip.textContent = accepted ? accepted + " accepted" : "all clear"; chip.className = "chip ok"; }

    const s = r.summary || {};
    const clean = (s.pass || 0) + (s.not_applicable || 0) + (s.note || 0);

    const oneRow = function (c) { return checkRow(c); };
    const group = function (title, gr) {
      return gr.length
        ? '<div class="fgroup">' + title + ' <span class="cnt">' + gr.length + "</span></div>" +
          gr.map(oneRow).join("")
        : "";
    };
    const groups = function (gr) {
      return group("Needs action", gr.filter(function (c) { return c.verdict !== "warn"; })) +
        group("Check this", gr.filter(function (c) { return c.verdict === "warn"; }));
    };

    if (down || guardTripped(r)) {
      sub.textContent = down
        ? "The engine is not answering, so nothing here describes what is being served."
        : GUARD_PAUSED ? "You paused NoMount, so nothing is served or hidden."
        : "The Suite disabled itself, so nothing is being injected.";
      list.innerHTML =
        '<div class="frow"><div class="fname">' +
        (down ? "The engine isn’t running" : GUARD_PAUSED ? "Paused by you" : "The bootloop guard tripped") + "</div>" +
        '<div class="fmean">' +
        (down
          ? "Nothing is being injected, so a clean result below says nothing about how you " +
            "look to an app."
          : GUARD_PAUSED ? "Resume it in Bootloop guard below."
          : "Re-arm it in Bootloop guard below, then reboot.") +
        '</div><div class="fmeta"><span class="tag info">' +
        (down ? "engine down" : GUARD_PAUSED ? "paused" : "guard tripped") + "</span></div></div>" +
        groups(attention);
      return;
    }
    if (!rows.length && ranSection(r, "device")) {
      if (!measuredReport(r)) {
        sub.textContent =
          "This report carries no checks, so it says nothing about this device - not that " +
          "there is nothing to report. Re-run the check.";
        list.innerHTML = "";
        return;
      }
      sub.textContent = clean + " check" + (clean === 1 ? "" : "s") +
        " ran across " + (r.sections || []).join(" and ") + ". Nothing " + (accepted ? "else " : "") + "to report.";
      list.innerHTML = okdHtml;
      return;
    }

    sub.textContent = "Everything that passed is left out. Items tagged “a detector can see this” " +
      "are visible to apps; the rest are for information.";
    let head = "";
    if (!ranSection(r, "device")) {
      head = '<div class="frow"><div class="fname">Only your plan was checked</div>' +
        '<div class="fmean">This report covers what your module set will do at the next boot. ' +
        "Nothing on the device itself was measured, so nothing here says whether what you " +
        "serve is detectable.</div>" +
        '<div class="fmeta"><span class="tag info">plan only</span>' +
        '<button class="act u-btn-end" ' +
        'data-act="runCheck">Check the device</button></div></div>';
    }
    let unmHead = "";
    if (unmeasured.length || s.complete === false) {
      unmHead = '<div class="frow"><div class="fname">' +
        (attention.length ? "Not a complete answer" : "Not everything could be measured") + "</div>" +
        '<div class="fmean">' + unmeasured.length + " check" +
        (unmeasured.length === 1 ? "" : "s") + " had nothing to look at when this ran, so " +
        (unmeasured.length === 1 ? "it is" : "they are") + " not " +
        (unmeasured.length === 1 ? "a pass" : "passes") + ". " +
        (attention.length
          ? "Read what is above first; several of these depend on it."
          : "The usual reason is timing: the boot pass runs before any app has opened an " +
            "injected file, so the checks that need a running app cannot answer then. " +
            "Run them now that the device is up.") + "</div>" +
        '<div class="fmeta"><span class="tag info">not measured</span>' +
        '<button class="act u-btn-end" ' +
        'data-act="runCheck">Run them now</button></div></div>';
    }
    list.innerHTML = head +
      groups(attention) +
      (unmeasured.length ? '<div class="fgroup">Not measured <span class="cnt">' +
        unmeasured.length + "</span></div>" + unmHead + unmeasured.map(oneRow).join("")
        : unmHead) + okdHtml;
  }

  function checkRow(c, accepted) {
    const b = [];
    b.push('<div class="frow" id="chk-' + esc(c.id) + '">');
    // Lead with the plain-English meaning the backend already writes for 65 of these, and keep
    // the check's own name as the secondary technical label. Leading with "readdir ino vs stat
    // ino" told the reader nothing they could act on.
    if (c.meaning) {
      b.push('<div class="fname">' + esc(redactUids(c.meaning)) + "</div>");
      b.push('<div class="fmean">' + esc(c.name) + "</div>");
    } else {
      b.push('<div class="fname">' + esc(c.name) + "</div>");
    }
    if (c.verdict === "reboot") {
      b.push('<div class="fmean"><b>Next:</b> reboot to finish this one.</div>');
    }
    if (c.owner) b.push('<div class="fowner">From: <b>' + esc(c.owner) + "</b></div>");
    b.push('<div class="fmeta"><span class="tag ' + (accepted || c.verdict === "note" ? "off" : "info") + '">' +
           (accepted ? "accepted" : esc(verdictLabel(c))) + "</span>" +
           (detectorSees(c) ? '<span class="tag info">a detector can see this</span>' : "") +
           '<span class="tag off">' + esc(c.section || "") + "</span>" +
           (c.verdict === "reboot"
             ? '<button class="act u-btn-end" data-act="rebootDevice">Reboot</button>' : "") +
           "</div>");
    const acts = accepted ? [] : (c.fixes || []).map(function (f, i) {
      return ['data-act="runFix" data-arg="' + esc(c.id) + '" data-fix="' + i + '"', f.label];
    });
    if (ROW_ID_RE.test(c.id || "") && (accepted || c.verdict === "warn")) {
      acts.push(accepted ? ['data-act="unacceptRow" data-arg="' + esc(c.id) + '"', "Undo"]
        : ['data-act="acceptRow" data-arg="' + esc(c.id) + '"', "This is fine for me"]);
    }
    if (acts.length) {
      b.push('<div class="fmeta">' + acts.map(function (a, i) {
        return '<button class="act ' + (i ? "u-btn-mid" : "u-btn-end") + '" ' + a[0] + ">" + esc(a[1]) + "</button>";
      }).join("") + "</div>");
    }
    b.push('<details><summary>What was measured</summary><div class="ev">' +
           esc(redactUids(c.evidence || "(nothing recorded)")) +
           (c.oracle ? "\n\nhow an app would use it: " + esc(c.oracle) : "") +
           "</div></details>");
    b.push("</div>");
    return b.join("");
  }

  // Device facts for a copied report. PATH is set because a manager may exec with none, and
  // an lsmod that printed nothing is "?", not "no kernelsu.ko".
  function envFacts() {
    return exec("export PATH=/system/bin:/system/xbin:/vendor/bin; " +
      'echo "$(getprop ro.product.marketname)|$(getprop ro.build.version.release)|' +
      '$(getprop ro.build.id)|$(uname -r)|$(uname -v)|$(getprop ro.product.model)|' +
      '$(l=$(lsmod 2>/dev/null); if [ -n "$l" ]; then printf "%s\\n" "$l" | grep -c -i kernelsu; else echo "?"; fi)|' +
      '$(if [ -d /data/adb/ap ]; then echo APatch; elif [ -d /data/adb/ksu ]; then echo KernelSU family; ' +
      'elif [ -d /data/adb/magisk ]; then echo Magisk; fi)|' +
      '$(/data/adb/ksud -V 2>/dev/null || /data/adb/apd -V 2>/dev/null || magisk -v 2>/dev/null)"', READ);
  }
  function managerLine(name, ver) {
    const v = String(ver || "").split("\n")[0].trim();
    return "manager: " + (name || "unknown") + (v ? " (" + v + ")" : "");
  }
  function engineLine() {
    if (CHECK.engine === null || CHECK.engine === undefined) return "engine: not responding";
    const ev = VERSIONS && VERSIONS.ev;
    return "engine: v" + (ev ? ev.proto : CHECK.engine) + (ev && ev.build ? " (" + ev.build + ")" : "") + ", " +
      (ENGINE_SRC === "builtin" ? "in kernel" : ENGINE_SRC === "module" ? "as a module" : "source unknown");
  }
  function rootLine(v) {
    return "root: " + (!v || v === "?" ? "unknown (lsmod gave nothing)"
      : v !== "0" ? "kernelsu.ko loaded (KernelSU in LKM mode)" : "no kernelsu.ko in lsmod");
  }
  async function copyReport(btn) {
    if (!CHECK && !engineDown(CHECK)) { toast("Run the check first."); return; }
    if (!CHECK) {
      // No engine means no report will ever exist, so hand over what can be gathered without
      // one rather than refusing - this is the install that most needs to be reportable.
      const d = busy(btn, "Copying...");
      const e = await envFacts();
      const q = (e.stdout || "").trim().split("|");
      // The engine module loader logs every KMI it tried under post-fs-data.
      const bl = await exec("/system/bin/grep -F '[post-fs-data]' /data/adb/nomount/boot.log " +
                            "| /system/bin/tail -n 25", READ);
      await zipVariant();
      const t = [
        "NoMount Suite " + SUITE_VERSION +
          (SUITE_COMMIT && SUITE_COMMIT !== "dev" ? " (" + SUITE_COMMIT + ")" : "") + " · check",
        "device: " + (q[0] || q[5] || "?") + " · Android " + (q[1] || "?") + " · " + (q[2] || "?"),
        "kernel: " + (q[3] || "?") + (q[4] ? " · " + q[4] : ""),
        rootLine(q[6]),
        "engine: not responding (" + (ENGINE_STATE || "unknown") + ", " +
          (ZIP_VARIANT || "zip unknown") + "), so no check could run",
      ].concat((bl.stdout || "").trim()
        ? ["", "boot.log, post-fs-data:", redactBootLog(bl.stdout.trim())] : []).join("\n");
      let copied = false;
      try {
        await navigator.clipboard.writeText(t);
        copied = true;
      } catch (err) { copied = false; }
      d();
      if (copied) toast("Report copied.");
      else {
        $("auditout").textContent = t;
        const dd = $("auditout").closest("details");
        if (dd) dd.open = true;
        $("devtools").open = true;
        toast("Clipboard unavailable. The report is in Raw report, ready to select.");
      }
      return;
    }
    const done = busy(btn, "Copying...");
    const env = await envFacts();
    const p = (env.stdout || "").trim().split("|");
    const s = CHECK.summary || {};
    const lines = [
      "NoMount Suite " + (CHECK.suite || SUITE_VERSION) +
        (SUITE_COMMIT && SUITE_COMMIT !== "dev" ? " (" + SUITE_COMMIT + ")" : "") + " · check",
      "device: " + (p[0] || p[5] || "?") + " · Android " + (p[1] || "?") + " · " + (p[2] || "?"),
      "kernel: " + (p[3] || "?") + (p[4] ? " · " + p[4] : ""),
      rootLine(p[6]),
      engineLine(),
      managerLine(p[7], p[8]),
      "hidden apps: " + (HIDDEN_APPS === null || HIDDEN_APPS < 0 ? "unknown" : HIDDEN_APPS),
      "guard: " + (((CHECK.checks || []).find(function (c) { return c.id === "boot-guard-armed"; }) || {}).evidence || "unknown"),
      "sections: " + ((CHECK.sections || []).join(", ") || "?"),
      "rules: " + (CHECK.rules === null || CHECK.rules === undefined
        ? "could not enumerate"
        : CHECK.rules + " across " + (CHECK.directories === null || CHECK.directories === undefined
            ? "?" : CHECK.directories) + " directories"),
      "summary: " + (s.fail || 0) + " failed, " + (s.reboot || 0) + " pending reboot, " +
        (s.unmeasured || 0) + " unmeasured, " + (s.warn || 0) + " warnings, " +
        (s.pass || 0) + " passed, " + (s.not_applicable || 0) + " n/a, " + (s.note || 0) + " notes",
      "verdict: " + (CHECK.verdict || "?"),
      "accepted: " + ((CHECK.accepted_rows || []).map(function (c) { return c.name; }).join(", ") || acceptedCount(CHECK)),
      ""
    ];
    (CHECK.checks || []).forEach(function (c) {
      if (!isShown(c.verdict)) return;
      lines.push("[" + String(c.verdict).toUpperCase() + "] " + c.name + " (" + c.section + ")");
      if (c.owner) lines.push("  from: " + c.owner);
      // BOTH label formats: audit.rs writes "uid N (hidden)", doctor.rs writes
      // "hidden uid N". `fetchCheckReport` does not set NM_REDACT_HIDE_LIST, so the real appid is in
      // the JSON and this is the only thing standing between it and a pasted bug report.
      lines.push("  measured: " + redactUids(c.evidence));
      if (c.meaning) lines.push("  means: " + redactUids(c.meaning));
      lines.push("");
    });
    // The incident record is the evidence a bootloop report needs, and re-arming moves it.
    const inc = await readIncident();
    if (inc.txt) lines.push(inc.prev ? "previous incident (guard re-armed):" : "incident:",
                            redactIncident(inc.txt), "");
    const text = lines.join("\n");
    let ok = false;
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch (e) { ok = false; }
    done();
    if (ok) toast("Report copied.");
    else {
      $("auditout").textContent = text;
      const d = $("auditout").closest("details");
      if (d) d.open = true;
      $("devtools").open = true;
      toast("Clipboard unavailable. The report is in Raw report, ready to select.");
    }
  }

  function _healthShow(txt) { const o = $("healthout"); o.classList.remove("u-hide"); o.textContent = txt.trim() || "(no output)"; }

  async function runSnapshot(btn) {
    const q = await exec("[ -f /data/adb/nomount/snapshot.txt ] && echo 1 || echo 0", READ);
    const has = q.stdout.trim();
    if (q.errno !== 0 || !/^[01]$/.test(has)) { toast("Could not check for a saved baseline, nothing was changed", "bad"); return; }
    if (has === "1" && !(await confirmAction(
      "Replace the saved baseline?",
      "Compare checks this device against the baseline you saved when you were happy with it. " +
      "A new one overwrites that reference with today's state, including anything that has " +
      "drifted since. The old baseline cannot be recovered.",
      "Replace"))) return;
    const done = busy(btn, "Saving...");
    const r = await nm("snapshot");
    _healthShow((r.stdout || "") + (r.stderr || ""));
    toast(r.errno === 0 ? "Baseline saved" : "Could not save the baseline", r.errno === 0 ? "ok" : "bad");
    done();
  }
  async function runVerify(btn) {
    const done = busy(btn, "Comparing...");
    const r = await nm("verify");
    const txt = (r.stdout || "") + (r.stderr || "");
    _healthShow(txt);
    // A newer CLI exits 2 on drift; an older one exits 0 and only says so.
    const drift = /DRIFT|\b[1-9]\d* field\(s\) drifted/.test(txt);
    const incomplete = /^verify: incomplete/m.test(txt);
    if ((r.errno !== 0 && !(r.errno === 2 && (drift || incomplete || /no snapshot yet/.test(txt)))) || !txt.trim()) toast("Compare did not run", "bad");
    else if (drift) toast("Changed since the baseline · see output", "bad");
    else if (incomplete) toast("Not every field was compared · see output", "");
    else if (/no snapshot yet/.test(txt)) toast("No baseline yet. Save one first", "");
    else if (/no drift/.test(txt)) toast("Matches the baseline", "ok");
    else toast("Compare gave no verdict · see output", "");
    done();
  }
  // Read from Download, so a report stays on the page after a reload or a save that timed out.
  const REPORT_RE = /^nm-report-[0-9-]+\.zip$/;
  let REPORT_NOTES = [];
  async function refreshReports() {
    const r = await exec("for f in /sdcard/Download/nm-report-*.zip; do [ -f \"$f\" ] && echo \"${f##*/}\"; done; true", READ);
    if (r.errno !== 0) return;
    const files = (r.stdout || "").split("\n").filter(function (f) { return REPORT_RE.test(f); }).sort().reverse();
    const box = $("reportbox");
    if (!files.length) REPORT_NOTES = [];
    box.innerHTML = !files.length ? "" : files.map(function (f) {
      return '<div class="blk"><span class="bmid"><span class="bn">' + esc(f) + "</span>" +
        '<span class="bs">In Download</span></span>' +
        '<button class="act u-btn-tight" data-act="deleteReport" data-arg="' + esc(f) + '">Delete the file</button></div>';
    }).join("") +
      '<p class="note">Nothing was sent. Attach the file to a bug report on GitHub, then delete it here: ' +
      "any app with storage access can read it.</p>" +
      '<div class="row"><button class="act primary" data-act="openIssue">Open GitHub</button></div>' +
      REPORT_NOTES.map(function (n) { return '<p class="note">' + esc(n) + "</p>"; }).join("");
    box.classList.toggle("u-hide", !files.length);
  }
  async function reportProblem(btn) {
    if (!(await confirmAction("Save a problem report?",
      "One zip file is saved to Download, and nothing is sent. App names, serial numbers and account " +
      "names are removed, but system apps you do not hide from can still be named. It also shows which " +
      "modules you use, so read it before you post it publicly.",
      "Save", "ok"))) return;
    const done = busy(btn, "Saving...");
    const r = await nm("export --report");
    done();
    const file = ((r.stdout || "").match(/^report: (\/sdcard\/Download\/nm-report-[0-9-]+\.zip)$/m) || [])[1];
    if (r.errno !== 0 || !file) {
      toast(failText(r, "The report could not be saved"), "bad");
    } else {
      const said = function (head, re) { const m = (r.stdout || "").match(re); return m ? [head + m[1]] : []; };
      REPORT_NOTES = said("Left out: ", /^left out: (.+)$/m).concat(said("Shortened: ", /^shortened: (.+)$/m));
    }
    refreshReports();
  }
  const NEW_ISSUE = "https://github.com/Bouteillepleine/NoMount-Suite/issues/new?template=bug_report.md";
  async function openIssue(btn) {
    const done = busy(btn, "Opening...");
    // `am` can print an error and still exit 0.
    const r = await exec("export PATH=/system/bin:/system/xbin:/vendor/bin; am start -a android.intent.action.VIEW -d " +
      shq(NEW_ISSUE) + " 2>&1");
    done();
    if (r.errno !== 0 || /^Error/m.test(r.stdout || "")) {
      toast("Could not open a browser. Go to github.com/Bouteillepleine/NoMount-Suite, then Issues.", "bad");
    }
  }
  async function deleteReport(btn, name) {
    if (!REPORT_RE.test(name || "")) return;
    const file = "/sdcard/Download/" + name;
    const done = busy(btn);
    const r = await exec("/system/bin/rm -f " + shq(file));
    done();
    toast(r.errno === 0 ? "Report deleted" : failText(r), r.errno === 0 ? "ok" : "bad");
    refreshReports();
  }
  async function runExport(btn) {
    if (!(await confirmAction(
      "Write diagnostics to /sdcard/Download?",
      "Any app with storage permission can read that folder. The check report, the fingerprint, " +
      "your rule list and your mount table go there. The apps you hide from, and what is being " +
      "spoofed, are deliberately left out of a shared destination.",
      "Export"))) return;
    const done = busy(btn, "Exporting...");
    const r = await nm("export");
    const txt = (r.stdout || "") + (r.stderr || "");
    _healthShow(txt);
    const zip = (txt.match(/zip: (\S+\.zip)/) || [])[1];
    const path = zip || (txt.match(/exported to (\S+)/) || [])[1];
    toast(path ? "Exported to " + path + (zip ? " - attach that file to the issue" : "") : "Export failed",
          path ? "ok" : "bad");
    done();
  }
  // ---- backup and restore, on `nomount config` ----
  const CFG_NAMES = {
    "uidhide": "Hidden apps",
    "uidhide.conf": "Hiding options",
    "whiteouts.txt": "Hidden paths",
    "public.txt": "Always visible files",
    "blocklist": "Modules not served",
    "absorb-skip.txt": "Mounts left alone",
    "absorb.conf": "Take over other modules' mounts",
    "accepted.list": "Accepted findings",
  };
  const BACKUP_DIR = "/data/adb/nomount/backup/", COPY_DIR = "/sdcard/Download/";
  const BACKUP_RE = /^settings-backup-\d{8}-\d{6}\.txt$/;
  // Any app with storage access can write Download, so the file is read once: what the dry
  // run showed is what is imported.
  const RESTORE_TMP = "/data/adb/nomount/.restore.txt";
  let RESTORE_FILES = [];
  let RESTORE_BUSY = false;
  // Newest first, each a full path.
  async function backupFiles() {
    const r = await exec("for f in " + shq(BACKUP_DIR) + "settings-backup-*.txt " + shq(COPY_DIR) +
      'settings-backup-*.txt; do [ -f "$f" ] && [ ! -L "$f" ] && echo "$f"; done; true', READ);
    const base = function (f) { return f.replace(/^.*\//, ""); };
    return (r.stdout || "").split("\n").filter(function (f) {
      return (f.indexOf(BACKUP_DIR) === 0 || f.indexOf(COPY_DIR) === 0) && BACKUP_RE.test(base(f));
    }).sort(function (a, b) { return base(a) < base(b) ? 1 : base(a) > base(b) ? -1 : 0; });
  }
  async function backupSettings(btn) {
    const done = busy(btn, "Saving...");
    const d = new Date(), two = function (n) { return String(n).padStart(2, "0"); };
    const file = BACKUP_DIR + "settings-backup-" + d.getFullYear() + two(d.getMonth() + 1) +
      two(d.getDate()) + "-" + two(d.getHours()) + two(d.getMinutes()) + two(d.getSeconds()) + ".txt";
    const m = await exec("umask 077; /system/bin/mkdir -p " + shq(BACKUP_DIR));
    const r = m.errno === 0 ? await nm("config export " + shq(file)) : m;
    done();
    const warn = ((r.stdout || "").match(/^warning: .*$/m) || [])[0];
    if (r.errno !== 0) toast(failText(r), "bad");
    else if (warn) toast("Saved, but Restore will refuse it until you fix one entry.\n" + warn, "bad");
    else toast("Backup saved", "ok");
  }
  async function copyBackup(btn) {
    const file = (await backupFiles()).filter(function (f) { return f.indexOf(BACKUP_DIR) === 0; })[0];
    if (!file) { toast("No backup yet. Tap Back up first."); return; }
    if (!(await confirmAction("Copy the newest backup to Download?",
      "The private backup is deleted if you uninstall the Suite. A copy in Download stays, but any app " +
      "with storage access can read it, and it lists the apps you hide from. Move it somewhere " +
      "private, then delete the copy.", "Copy"))) return;
    const done = busy(btn, "Saving..."), copy = COPY_DIR + file.replace(/^.*\//, "");
    const r = await exec("/system/bin/cp " + shq(file) + " " + shq(copy));
    done();
    if (r.errno !== 0) { toast(failText(r), "bad"); return; }
    RESTORE_FILES = [copy];
    const box = $("restorebox");
    box.classList.remove("u-hide");
    box.innerHTML = '<div class="blk-head">Copied to Download</div>' + backupRow(copy, 0, false);
  }
  function backupRow(f, i, open) {
    const copy = f.indexOf(COPY_DIR) === 0;
    return '<div class="blk"><span class="bmid"><span class="bn">' + esc(f.replace(/^.*\//, "")) + "</span>" +
      (open ? '<span class="bs">' + (copy ? "In Download" : "Private") + "</span>" : "") + "</span>" +
      (copy ? '<button class="act u-btn-tight" data-act="deleteCopy" data-arg="' + i + '">' +
        (open ? "Delete" : "Delete the copy") + "</button>" : "") +
      (open ? '<button class="act u-btn-tight" data-act="restorePick" data-arg="' + i + '">Open</button>' : "") + "</div>";
  }
  async function deleteCopy(btn, i) {
    const file = RESTORE_FILES[Number(i)];
    if (!file || file.indexOf(COPY_DIR) !== 0) return;
    const kept = (await backupFiles()).indexOf(file.replace(COPY_DIR, BACKUP_DIR)) >= 0;
    if (!kept && !(await confirmAction("Delete this backup?",
      "There is no private backup with this name, so this may be your only one.", "Delete"))) return;
    const r = await exec("/system/bin/rm -f " + shq(file));
    toast(r.errno === 0 ? "Copy deleted" : failText(r), r.errno === 0 ? "ok" : "bad");
    if (r.errno === 0) restoreClose();
  }
  async function restoreList(btn) {
    const box = $("restorebox"), done = busy(btn, "Looking...");
    RESTORE_FILES = await backupFiles();
    done();
    box.classList.remove("u-hide");
    box.innerHTML = RESTORE_FILES.length
      ? '<div class="blk-head">Pick a backup</div>' +
        RESTORE_FILES.map(function (f, i) { return backupRow(f, i, true); }).join("")
      : '<div class="blk-none">No backup found. To use one from another phone, put it in Download.</div>';
  }
  async function restorePick(btn, i) {
    const file = RESTORE_FILES[Number(i)];
    // One preview or restore at a time: they share one file.
    if (!file || RESTORE_BUSY) return;
    RESTORE_BUSY = true;
    const box = $("restorebox"), done = busy(btn);
    // One byte over the limit `config import` takes, so a larger file is refused, not cut.
    const c = await exec("umask 077; /system/bin/rm -f " + shq(RESTORE_TMP) + "; /system/bin/head -c 1048577 " +
      shq(file) + " > " + shq(RESTORE_TMP));
    const r = c.errno === 0 ? await nm("config import " + shq(RESTORE_TMP) + " --dry-run") : c;
    done();
    RESTORE_BUSY = false;
    const rows = [];
    (r.stdout || "").split("\n").forEach(function (l) {
      const m = /^(\S+)\twould be (replaced|created|removed)$/.exec(l);
      if (m) rows.push({ name: m[1], how: m[2] === "created" ? "added" : m[2], lines: [] });
      else if (rows.length && /^ {2}[+-] /.test(l)) rows[rows.length - 1].lines.push(l.trim());
    });
    if (r.errno !== 0 || !rows.length) {
      await exec("/system/bin/rm -f " + shq(RESTORE_TMP));
      toast(r.errno !== 0 ? failText(r) : "Nothing to restore. It matches your settings", r.errno !== 0 ? "bad" : "ok");
      return;
    }
    box.innerHTML = '<div class="blk-head">This would change</div>' + rows.map(function (m) {
      const known = Object.prototype.hasOwnProperty.call(CFG_NAMES, m.name);
      return '<div class="blk"><span class="bmid"><span' + (known ? ">" + CFG_NAMES[m.name] : ' class="bn">' + esc(m.name)) +
        '</span><span class="bs">' + m.how + "</span>" +
        (m.lines.length ? '<span class="cfgd">' + esc(m.lines.join("\n")) + "</span>" : "") + "</span></div>";
    }).join("") +
      '<p class="note">Settings not listed stay as they are. This needs a reboot.</p>' +
      (file.indexOf(COPY_DIR) === 0
        ? '<p class="note">This file was in Download, where other apps can change it. Check the entries first.</p>' : "") +
      '<div class="btns"><button class="act" data-act="restoreCancel">Cancel</button>' +
      '<button class="act primary" data-act="restoreApply">Restore</button></div>';
  }
  function restoreClose() {
    if (RESTORE_BUSY) return;
    $("restorebox").classList.add("u-hide");
    $("restorebox").innerHTML = "";
    return exec("/system/bin/rm -f " + shq(RESTORE_TMP));
  }
  async function restoreApply(btn) {
    if (RESTORE_BUSY) return;
    RESTORE_BUSY = true;
    const done = busy(btn, "Restoring...");
    markDirty();
    const r = await nm("config import " + shq(RESTORE_TMP));
    done();
    RESTORE_BUSY = false;
    toast(r.errno === 0 ? "Restored · reboot to finish" : failText(r), r.errno === 0 ? "ok" : "bad");
    if (r.errno !== 0) return;
    noteReboot("restore");
    await restoreClose();
    await refreshAll();
    rebootDevice(null, "Your settings are restored.");
  }

  async function copyIncident(btn) {
    const t = ($("incidentout").textContent || "").trim();
    if (!t) { toast("No incident to copy."); return; }
    try {
      await navigator.clipboard.writeText(redactIncident(t));
      toast("Incident copied.");
    } catch (e) {
      toast("Clipboard unavailable. Long-press the text in the card to select it.");
    }
  }

  // Re-arming renames incident.log to incident.prev, and the card and Copy report fall back
  // to it: the dialog promises Copy incident still works until the next one.
  async function readIncident() {
    const r = await exec("N=/data/adb/nomount; if [ -s $N/incident.log ]; then echo log; " +
      "/system/bin/cat $N/incident.log; elif [ -s $N/incident.prev ]; then echo prev; " +
      "/system/bin/cat $N/incident.prev; fi 2>/dev/null", READ);
    const raw = (r && r.stdout) || "";
    const nl = raw.indexOf("\n");
    const kind = (nl < 0 ? raw : raw.slice(0, nl)).trim();
    if (kind !== "log" && kind !== "prev") return { txt: raw.trim(), prev: false };
    return { txt: nl < 0 ? "" : raw.slice(nl + 1).trim(), prev: kind === "prev" };
  }
  let INCIDENT_PREV = false;

  // The commands a row may offer. A report from another build must not run anything else.
  const FIX_VERBS = ["public add", "module serve", "module skip"];
  const FIX_PLAIN = ["uid apply", "guard rearm", "guard resume", "reload", "absorb"];
  async function runFix(btn, ev, id) {
    const c = checkById(id);
    const f = c && c.fixes && c.fixes[Number(btn.getAttribute("data-fix"))];
    const verb = f && Array.isArray(f.args) ? f.args.slice(0, 2).join(" ") : "";
    const rest = verb ? f.args.slice(2) : [];
    const plain = FIX_PLAIN.indexOf(verb) >= 0 && !rest.length;
    if (!plain && (FIX_VERBS.indexOf(verb) < 0 || !rest.length)) {
      toast("This fix is no longer offered. Run the check again.", "bad");
      return;
    }
    if (f.confirm && !(await confirmAction(f.label + "?", f.confirm, f.label))) return;
    const done = busy(btn);
    markDirty();
    const r = plain
      ? (verb === "uid apply" ? await nm("uid apply")
        : verb === "guard rearm" ? await nm("guard rearm")
        : verb === "guard resume" ? await nm("guard resume")
        : verb === "absorb" ? await nm("absorb") : await nm("reload"))
      : verb === "public add"
      ? await nm("public add " + rest.map(function (p) { return `${shq(p)}`; }).join(" "))
      : verb === "module serve" ? await nm("module serve " + shq(rest[0]))
      : await nm("module skip " + shq(rest[0]));
    let ok = r.errno === 0;
    let msg = verb === "reload" ? reloadSaid(r) : verb === "absorb" ? absorbSaid(r)
      : ok ? ((r.stdout || "").trim().split("\n").pop().replace(/^ok:\s*/, "") || "Done")
           : failText(r, ((r.stdout || "") + (r.stderr || "")).trim());
    if (ok && f.reload) {
      const rl = await nm("reload");
      ok = rl.errno === 0;
      msg = ok ? msg.replace(/ - Reload\b.*$/, "") : "Saved, but Reload failed. " + failText(rl, (rl.stderr || "").trim());
    }
    toast(msg, ok && !(verb === "absorb" && absorbFailed(r)) ? "ok" : "bad");
    RULES = null;
    PLAN_BY_MODULE = null;
    done();
    await refreshAll();
    // A partial reload (3) changed something too.
    if (ok || r.errno === 3) recheck();
  }

  // Choices saved in this boot that only the next one applies, for the banner.
  const NOTE_KEY = "nm_reboot_note";
  const NOTES = {
    module: "your module choice is saved",
    restore: "your settings are restored",
  };
  function rebootNotes() {
    let n = null;
    try { n = JSON.parse(localStorage.getItem(NOTE_KEY) || "null"); } catch (e) {}
    return n && BOOT_ID && n.boot === BOOT_ID && Array.isArray(n.why)
      ? n.why.filter(function (k) { return Object.prototype.hasOwnProperty.call(NOTES, k); }) : [];
  }
  function noteReboot(why) {
    if (!BOOT_ID) return;
    const all = new Set(rebootNotes().concat([why]));
    try { localStorage.setItem(NOTE_KEY, JSON.stringify({ boot: BOOT_ID, why: [...all] })); } catch (e) {}
    refreshRebootNotice();
  }
  // Everything that waits for a reboot, in one line.
  async function refreshRebootNotice() {
    const w = $("rebootwarn");
    if (!w) return;
    const r = await exec("N=/data/adb/nomount; echo apk $(/system/bin/grep -c . $N/pm-reboot.list 2>/dev/null); " +
      "n=0; for u in /data/adb/modules_update/*/; do [ -d \"$u\" ] && n=$((n+1)); done; echo upd $n", READ);
    const num = function (k) {
      const m = ((r && r.stdout) || "").match(new RegExp("^" + k + " (\\d+)", "m"));
      return m ? Number(m[1]) : 0;
    };
    const apk = num("apk"), upd = num("upd");
    const rows = CHECK && CHECK.checks && !otherBoot(CHECK)
      ? CHECK.checks.filter(function (c) {
          return c.verdict === "reboot" && c.name !== "my_* changes wait for the next boot";
        }).length
      : 0;
    const why = [];
    if (apk > 0) why.push(apk + " system APK" + (apk > 1 ? "s" : "") + " changed; apps over them can force-close until then");
    if (upd > 0) why.push(upd + " module update" + (upd > 1 ? "s" : "") + " staged");
    // While parked or paused a reboot alone serves nothing.
    if (PENDING_MY > 0 && GUARD_TRIPPED !== true) why.push(PENDING_MY + " my_* file" + (PENDING_MY > 1 ? "s" : "") + " wait for the boot pass");
    if (REARMED && !PAUSE_NEXT) why.push("NoMount comes back on");
    rebootNotes().forEach(function (k) { why.push(NOTES[k]); });
    if (rows > 0) why.push(rows + " finding" + (rows > 1 ? "s" : "") + " in Checks finish at reboot");
    w.hidden = !why.length;
    if (why.length) {
      w.innerHTML = "\u{1F504} <b>Reboot to finish</b> " + esc(why.join(" · ")) + " " +
        '<button class="act u-btn-tight" data-act="rebootDevice">Reboot</button>';
    }
  }

  // The names of FinaSU's mount settings that leave NoMount out.
  const FOLK_NAMES = { builtin: "Built-in (Magic Mount)", nomount: "Built-in (VFS)", off: "Mounting off" };
  // What service.sh found when the manager never called NoMount.
  function noEntryText(cause, folk) {
    return cause === "folk" ? "FinaSU did not call NoMount: its Folk Mount setting is " +
        (Object.prototype.hasOwnProperty.call(FOLK_NAMES, folk) ? FOLK_NAMES[folk] : "not Automatic") +
        ". Set it to Automatic, then reboot."
      : cause === "engine" ? "FinaSU serves your modules itself, because the Suite has no engine for this kernel."
      : cause === "script" ? "The manager did not run NoMount’s mount script. Reboot. If it happens again, tap Report a problem in Checks."
      : "On KernelSU that means the manager has no metamodule support: update it.";
  }
  async function refreshIncident() {
    const inc = await readIncident();
    const txt = inc.txt;
    INCIDENT_PREV = inc.prev;
    const card = $("incidentcard");
    if (!txt || inc.prev) {
      if (txt) {
        card.classList.remove("u-hide");
        $("incidentout").textContent = txt;
        $("incchip").textContent = "previous · re-armed";
        $("incnote").textContent =
          "Kept from the boot that tripped the guard, which has since been re-armed. Not live state.";
      } else {
        card.classList.add("u-hide");
      }
      const w = $("incwarn");
      if (w) w.hidden = true;
      return;
    }
    card.classList.remove("u-hide");
    $("incidentout").textContent = txt;
    // Not every incident is a guard trip: a missing engine binary writes one, and so does a
    // boot the manager ran no mount pass for, which service.sh writes as current state.
    const binary = /reason=engine did not run|engine binary/i.test(txt);
    const noEntry = /^reason=no boot entry point/m.test(txt);
    const loop = /^reason=system_server restarted/m.test(txt);
    $("incchip").textContent = binary ? "engine binary missing"
      : noEntry ? "mount pass never ran" : loop ? "crash loop" : "bootloop guard";
    $("incnote").textContent = binary
      ? "Saved when a boot found no runnable engine binary. Not live state."
      : noEntry ? "Written by a boot whose manager never ran the mount pass, so nothing was injected."
      : loop ? "Saved when system_server kept restarting before boot completed. Not live state."
      : "Saved when the bootloop guard fired. Not live state.";
    const el = $("incwarn");
    if (el) {
      const dr = await exec("D=/data/adb/nomount/disabled; [ -e $D ] || { echo 0; exit 0; }; " +
        "/system/bin/grep -q '^paused' $D 2>/dev/null && echo paused || echo 1", READ);
      const mark = ((dr && dr.stdout) || "").trim();
      if (mark === "paused") { el.hidden = true; return; }
      const off = mark === "1";
      let now = false, holder = "";
      if (noEntry && !off) {
        const nr = await exec('b=$(/system/bin/cat /proc/sys/kernel/random/boot_id 2>/dev/null); ' +
          '[ -n "$b" ] && [ "$(/system/bin/cat /data/adb/nomount/mountpass.ts 2>/dev/null)" != "$b" ] ' +
          "&& echo 1 $([ -L /data/adb/metamodule ] && /system/bin/readlink -f /data/adb/metamodule 2>/dev/null) || echo 0", READ);
        const out = ((nr && nr.stdout) || "").trim().split(/\s+/);
        now = out[0] === "1";
        // Another metamodule in the slot looks exactly like a manager without support.
        holder = (out[1] || "").replace(/.*\//, "");
        if (holder === "meta-nomount") holder = "";
      }
      const btn = '<button class="act u-btn-mid" data-act="openDetail">'
        + 'See what happened</button>';
      el.hidden = false;
      const field = function (k) {
        const m = txt.match(new RegExp("^" + k + "=(.*)$", "m"));
        return m ? m[1].trim() : "";
      };
      const why = field("reason"), hint = field("hint");
      el.innerHTML = off
        ? (why ? "\u26a0\ufe0f The Suite parked itself: " + esc(why) + ". "
               : "\u26a0\ufe0f The bootloop guard tripped and disabled the Suite. ") +
          "<b>Nothing is being injected</b> until you re-arm it. " +
          (hint ? "<br>" + esc(hint) + ". " : "") + btn
        : now && holder
        ? "\u26d4 The mount pass never ran this boot, so <b>nothing is being injected</b>. " +
          "Another metamodule (<span class=\"mono\">" + esc(holder) + "</span>) holds the " +
          "metamodule slot, so the manager never calls NoMount: remove it, or reinstall NoMount. " + btn
        : now
        ? "\u26d4 The mount pass never ran this boot, so <b>nothing is being injected</b>. " +
          noEntryText(field("cause"), field("folk_mount")) + " " + btn
        : "\u26a0\ufe0f An earlier boot recorded an incident. The Suite is running now \u2014 " +
          "this is a saved record, not current state. " + btn;
    }
  }
  async function clearIncident(btn) {
    if (!(await confirmAction(
      "Delete the incident record?",
      "The saved record of the failed boot is removed for good. It is the only copy of what " +
      "the Suite saved about that boot. Copy incident keeps a copy first.",
      "Delete"))) return;
    btn.disabled = true;
    // The banner used to be hidden BEFORE the delete and the result discarded, so a
    // refused rm left the record on disk with nothing on screen saying so.
    const r = await exec("/system/bin/rm -f " + shq(INCIDENT_PREV
      ? "/data/adb/nomount/incident.prev" : "/data/adb/nomount/incident.log"));
    if (r.errno === 0) {
      const el = $("incwarn");
      if (el) el.hidden = true;
      toast("Incident record cleared", "ok");
    } else {
      toast("Could not delete the incident record; it is still there. " +
            ((r.stderr || "").trim().split("\n")[0] || "the delete was refused"), "bad");
    }
    btn.disabled = false; refreshIncident();
  }
