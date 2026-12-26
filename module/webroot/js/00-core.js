  "use strict";
  const SUITE_VERSION = "dev";
  const SUITE_COMMIT = "dev";
  const SUITE_PROFILE = "dev";
  let execId = 0;
  const KSU = window.ksu;
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  function shq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }
  // Some explanations live only in a tooltip: make it reachable by keyboard and screen reader.
  function tipAttrs(tip) {
    return tip ? ' title="' + esc(tip) + '" tabindex="0" role="button"' : "";
  }
  // The one place the recovery step is named: the guard card lives on the Checks tab.
  const GUARD_HINT = "Re-arm it in Checks \u2192 Bootloop guard, then reboot.";
  const PAUSE_HINT = "Resume it in Checks \u2192 Bootloop guard.";
  function expandCard(id) {
    const card = $(id);
    if (!card || !card.classList.contains("collapsed")) return;
    card.classList.remove("collapsed");
    const h = card.querySelector(".card-h");
    if (h) { h.classList.add("open"); h.setAttribute("aria-expanded", "true"); }
  }
  document.getElementById("banner").hidden = !!(KSU && KSU.exec);

  const EXEC_TIMEOUT_MS = 120000;
  // Some managers hand the result back inside a javascript: URL, which decodes %xx: a %22 in
  // a log or a crash message would end the string it is quoted in and run as script. Ask the
  // host once, and escape every % for one that does this. No answer counts as one that does.
  let HOST_DECODES = null;
  async function hostDecodes() {
    const r = await execRaw("echo %41", {});
    const v = r.stdout.trim();
    if (v !== "%41" && v !== "A") HOST_DECODES = null;
    return v !== "%41";
  }
  function percentSafe(cmd) {
    const esc = "/system/bin/sed 's/%/%25/g'";
    return "{ _rc=$( { { { { (\n" + cmd + "\n); echo $? >&3; } | " + esc + " >&4; } 2>&1 | " + esc +
           " >&5; } 3>&1 4>&6 5>&7; } ); } 6>&1 7>&2; ( exit ${_rc:-1} )";
  }
  async function exec(cmd, opts = {}) {
    if (!HOST_DECODES) HOST_DECODES = hostDecodes();
    // A subshell: KernelSU Next runs commands in one lasting shell, where a bare `exit` ends it
    // and the result is lost.
    return execRaw((await HOST_DECODES) ? percentSafe(cmd) : "(\n" + cmd + "\n)", opts);
  }
  function execRaw(cmd, opts) {
    return new Promise((resolve) => {
      if (!KSU || !KSU.exec) { resolve({ errno: -1, stdout: "", stderr: "no webui env" }); return; }
      const name = "__nmcb" + (execId++);
      let settled = false;
      const finish = (r) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        delete window[name];
        resolve(r);
      };
      let timer = setTimeout(() => finish({
        errno: -1, stdout: "",
        stderr: "timed out after " + (EXEC_TIMEOUT_MS / 1000) +
                "s. It may still be running; reopen this pane to see the result",
      }), EXEC_TIMEOUT_MS);
      window[name] = (errno, stdout, stderr) =>
        finish({ errno: Number(errno), stdout: stdout || "", stderr: stderr || "" });
      const start = Date.now();
      try { KSU.exec(cmd, JSON.stringify(opts), name); }
      catch (e) { finish({ errno: -1, stdout: "", stderr: String(e) }); }
      // A synchronous bridge (ReSukiSU, KernelSU Next) returns only once the command has
      // finished, and its callback still has to hop the UI thread, so an overdue timer fired
      // first and dropped the real result. The command is done: give the callback a grace.
      if (!settled && Date.now() - start >= 1000) {
        clearTimeout(timer);
        timer = setTimeout(() => finish({
          errno: -1, stdout: "",
          stderr: "the root manager ran the command but did not return its result",
        }), 10000);
      }
    });
  }

  let NMBIN = null;
  async function bin() {
    if (NMBIN) return NMBIN;
    const abi = (await exec("getprop ro.product.cpu.abi")).stdout.trim() || "arm64-v8a";
    NMBIN = `/data/adb/modules/meta-nomount/bin/${abi}/nomount`;
    return NMBIN;
  }
  async function nmc() { return (await bin()).replace(/nomount$/, "nm"); }
  async function engineVersion() {
    const r = await exec(shq(await nmc()) + " v 2>/dev/null");
    const t = (r.stdout || "").trim().split(/\s+/);
    return /^\d+$/.test(t[0]) ? { proto: t[0], build: t[1] || "" } : null;
  }

  // my_* partitions change only at boot: reload and vfs clear leave them alone.
  const MY_PART_RE = /^\/(?:mnt\/vendor\/)?my_[^/]+\//;
  let PLAN_BY_MODULE = null;
  function planByModule(force) {
    if (PLAN_BY_MODULE && !force) return PLAN_BY_MODULE;
    PLAN_BY_MODULE = (async function () {
      const r = await exec(shq(await bin()) + " plan 2>/dev/null");
      if (r.errno !== 0) { PLAN_BY_MODULE = null; return null; }
      const modules = {};
      let total = 0;
      let expectLive = 0;
      const planned = new Set();
      (r.stdout || "").split("\n").forEach((l) => {
        const m = /^(inject|whiteout|bind)\s+(.*) <- (.*) \[([^\]]*)\]/.exec(l);
        if (!m) return;
        const kind = m[1], target = m[2], id = m[4];
        const serves = kind !== "bind" && l.indexOf("<< UNSERVABLE") < 0;
        if (serves) { expectLive++; planned.add(target); }
        const e = modules[id] ||
          (modules[id] = { files: 0, overlay: false, vfs: false, bind: false, want: 0, my: 0 });
        if (serves) { e.want++; if (MY_PART_RE.test(target)) e.my++; }
        e.files++;
        total++;
        if (kind === "bind") e.bind = true;
        else if (/\/overlay\/[^\s]*\.apk$/.test(target)) e.overlay = true;
        else e.vfs = true;
      });
      return { total, expectLive, modules, planned };
    })();
    return PLAN_BY_MODULE;
  }

  async function nm(args) {
    const b = await bin();
    const nmClient = b.replace(/nomount$/, "nm");
    return exec(`NM_BIN=${shq(nmClient)} ${shq(b)} ${args}`);
  }

  function failText(r, fallback) {
    const e = ((r && r.stderr) || "").trim();
    if (/you paused the Suite/.test(e)) return "Blocked. NoMount is paused. " + PAUSE_HINT;
    if ((r && r.errno === 5) || /bootloop guard has parked the Suite/.test(e)) {
      const why = (e.match(/Why: (.*?)\.(?: Hint: | `nomount guard)/) || [])[1];
      return "Blocked. The bootloop guard disabled the Suite, so nothing is injected. " +
             GUARD_HINT + (why ? "\nWhy: " + why : "");
    }
    return "Failed: " + ((fallback || "").trim() || e || "error");
  }

  const _SPIN = '<svg class="spin" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
    'stroke-width="2.4" stroke-linecap="round"><circle cx="12" cy="12" r="9" opacity=".25"/>' +
    '<path d="M21 12a9 9 0 0 0-9-9"/></svg>';
  function busy(btn, label) {
    if (!btn) return function () {};
    const html = btn.innerHTML, wasDisabled = btn.disabled;
    btn.disabled = true;
    btn.innerHTML = _SPIN + (label ? "<span>" + label + "</span>" : "");
    let restored = false;
    return function () {
      if (restored) return;
      restored = true;
      btn.innerHTML = html;
      btn.disabled = wasDisabled;
    };
  }

  // An error has to be readable: it stays long enough to read, a tap dismisses it, and a
  // long or multi-line one opens in full instead of vanishing after 2.4 s.
  function toast(msg, kind = "") {
    const t = $("toast");
    const full = String(msg == null ? "" : msg).replace(/^Failed: Error: /, "Failed: ");
    const lines = full.split("\n").map(s => s.trim()).filter(Boolean);
    const first = lines[0] || "";
    const more = lines.length > 1 || first.length > 160;
    t.textContent = more ? (first.length > 160 ? first.slice(0, 157) + "\u2026" : first) +
      " \u00b7 tap for details" : first;
    t._full = more ? full : "";
    t.className = "show " + kind;
    const ms = kind === "bad" ? Math.min(20000, 6000 + 50 * first.length) : 2400;
    clearTimeout(t._t); t._t = setTimeout(() => { t.className = ""; }, ms);
  }
  // "Removed X · Undo". `undo` puts back exactly what was removed.
  function toastUndo(msg, kind, undo) {
    toast(msg, kind);
    const t = $("toast"), b = document.createElement("button");
    b.className = "undo";
    b.textContent = "Undo";
    b.addEventListener("click", function (ev) {
      ev.stopPropagation();
      clearTimeout(t._t); t.className = "";
      b.disabled = true;
      undo();
    });
    t.append(" \u00b7 ", b);
    clearTimeout(t._t); t._t = setTimeout(() => { t.className = ""; }, 8000);
  }
  document.getElementById("toast").addEventListener("click", function () {
    const t = $("toast");
    clearTimeout(t._t); t.className = "";
    if (t._full) confirmAction("Details", t._full, "Close", "info");
  });

  let _cfClose = null;
  // kind "info" is a read-only popup: one neutral Close, no Cancel, nothing confirmed.
  // kind "ok" confirms something that is not destructive: a neutral verb, with Cancel.
  function confirmAction(title, body, verb, kind, noLabel) {
    return new Promise(function (resolve) {
      const wrap = $("confirm"), yes = $("cfYes"), no = $("cfNo");
      if (!wrap) { resolve(false); return; }
      if (_cfClose) _cfClose(false);
      const info = kind === "info";
      $("cfTitle").textContent = title;
      $("cfBody").textContent = body;
      yes.textContent = verb;
      yes.classList.toggle("danger", !info && kind !== "ok");
      no.textContent = noLabel || "Cancel";
      no.classList.toggle("u-hide", info);
      wrap.hidden = false;
      const returnTo = document.activeElement;
      const onKey = function (e) {
        if (e.key === "Escape") { done(false); return; }
        if (e.key !== "Tab") return;
        e.preventDefault();
        const first = info ? yes : no, last = yes;
        const fwd = !e.shiftKey;
        const next = document.activeElement === last ? (fwd ? first : no)
                   : document.activeElement === first ? (fwd ? last : last)
                   : first;
        try { next.focus(); } catch (err) {}
      };
      const onWrap = function (e) { if (e.target === wrap) done(false); };
      function done(v) {
        if (_cfClose !== done) return;
        _cfClose = null;
        wrap.hidden = true;
        yes.onclick = null; no.onclick = null; wrap.onclick = null;
        document.removeEventListener("keydown", onKey);
        try { if (returnTo && returnTo.focus) returnTo.focus(); } catch (err) {}
        resolve(v);
      }
      _cfClose = done;
      yes.onclick = function () { done(true); };
      no.onclick = function () { done(false); };
      wrap.onclick = onWrap;
      document.addEventListener("keydown", onKey);
      try { (info ? yes : no).focus(); } catch (e) {}
    });
  }

  async function rebootDevice(el, why) {
    if (!(await confirmAction("Reboot now?",
      (typeof why === "string" && why ? why + " " : "") +
      "The phone restarts straight away; anything unsaved in other apps is lost.",
      "Reboot"))) return;
    const r = await exec("/system/bin/svc power reboot || /system/bin/reboot");
    if (r.errno !== 0) toast("Could not reboot from here. Use the power menu.", "bad");
  }
  // A button after a message that was set with textContent.
  function addAction(el, act, label, arg, target) {
    if (!el) return;
    const b = document.createElement("button");
    b.className = "act u-btn-tight";
    b.setAttribute("data-act", act);
    if (arg) b.setAttribute("data-arg", arg);
    if (target) b.setAttribute("data-target", target);
    b.textContent = label;
    el.append(" ", b);
  }

  let RULES = null;
  let ENGINE_LIVE = null;
  // Why this page's own rule read failed, from nm's stderr: "live", "absent" (no engine in
  // the kernel), "denied" (SELinux), "unreachable", "refused" (the engine answered with an
  // errno), or "error" (the page could not ask).
  let ENGINE_STATE = null;
  let ZIP_VARIANT = null;
  // Only a --lite build has no lkm/. A test that could not run says neither, and the
  // variant stays unknown.
  async function zipVariant() {
    if (ZIP_VARIANT) return ZIP_VARIANT;
    const r = await exec("export PATH=/system/bin:/system/xbin:/vendor/bin; " +
                         "[ -d /data/adb/modules/meta-nomount/lkm ]; " +
                         "case $? in 0) echo lkm ;; 1) echo lite ;; esac");
    if (r.errno === 0 && /^(lkm|lite)$/.test(r.stdout.trim())) ZIP_VARIANT = r.stdout.trim();
    return ZIP_VARIANT;
  }
  // This boot's id, or null while unknown.
  let BOOT_ID = null;
  let GUARD_TRIPPED = null;
  // The marker is the user's own pause, not a guard trip.
  let GUARD_PAUSED = false;
  // A pause tapped since the last boot: everything still runs until the reboot.
  let PAUSE_NEXT = false;
  // The switch for every module: boot takes over the mounts they make. null until read.
  let TAKEOVER = null;
  // Apps on the hide list (-1: could not be checked), and whether the hero is otherwise clean.
  let HIDDEN_APPS = null;
  let HERO_CLEAN = null;
  let STATUS_GEN = 0;
  // Set by Reload when a system APK changed; refreshIncident shows it until a reboot.
  // my_* files refreshStatus found waiting for the boot pass; the reboot banner reads it.
  let PENDING_MY = 0;
