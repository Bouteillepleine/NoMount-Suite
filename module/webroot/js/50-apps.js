  "use strict";

  const UID_TARGET_RE = /^[A-Za-z0-9._*]+$/;
  async function uidOp(op, btn) {
    const v = $("uid").value.trim();
    if (!v) { toast("Enter a package name or UID", "bad"); return; }
    if (!UID_TARGET_RE.test(v)) { toast("Letters, digits, dots, underscores, and * for a glob", "bad"); return; }
    if (op === "unblock" && !(await confirmAction(
      "Stop hiding " + v + "?",
      v.indexOf("*") >= 0
        ? "That entry is a pattern. Every app it matches stops being hidden, including any that " +
          "install later, and the pattern itself is deleted from your list."
        : "This app sees your injected files again the moment it next looks, and the entry is " +
          "removed from your list.",
      "Stop hiding"))) return;
    const done = busy(btn, op === "block" ? "Hiding..." : "Unhiding...");
    const r = await nm(`uid ${op} ${shq(v)}`);
    // The row's Unhide already reads this line: a glob or the DenyList still covering the
    // app exits 0, and a green toast there says the opposite of what happened.
    const still = op === "unblock" && ((r.stdout || "") + "\n" + (r.stderr || ""))
      .split("\n").find(l => /stays hidden/.test(l));
    if (r.errno === 0 && still) {
      toast(still.replace(/^ok:\s*/, ""), "bad");
      refreshBlocked();
    } else if (r.errno === 0) {
      toast((r.stdout || "").replace(/^ok:\s*/, "").trim() || `${v} ${op === "block" ? "hidden" : "unhidden"}`, "ok");
      if (op === "block") $("uid").value = "";
      refreshBlocked();
    } else {
      toast("Failed: " + (r.stderr || "error"), "bad");
    }
    done();
  }
  async function refreshBlocked() {
    const box = $("blocked");
    const r = await nm("uid list");
    if (r.errno !== 0) {
      const uc0 = $("uidchip");
      if (uc0) uc0.textContent = "?";
      HIDDEN_APPS = -1;
      paintHideLine();
      box.innerHTML = `<div class="blk-none">Unknown \u2014 the hide list could not be read.</div>`;
      return;
    }
    const raw = (r.stdout || "").split("\n").map(s => s.trim()).filter(Boolean);
    // Only a tabbed line describes an app. `no blocked apps` is untabbed and is NOT always
    // first -- a kernel that did not answer the DenyList query prints its own untabbed line
    // ahead of it -- so testing lines[0] left both as rows, and neither matched the ladder
    // below, whose default was "live": the card read "Hidden apps - 2" on a device hiding
    // nothing. Diagnostics still show, under "Could not be checked", counted as neither.
    const SENTINEL = "no blocked apps";
    const lines = raw.filter(l => l.indexOf("\t") !== -1);
    const diag = raw.filter(l => l.indexOf("\t") === -1 && l !== SENTINEL);
    const none = !lines.length && !diag.length;
    const uc = $("uidchip");
    if (none && uc) uc.textContent = "0";
    if (none) {
      HIDDEN_APPS = 0;
      paintHideLine();
      box.innerHTML = `<div class="blk-none">No per-UID hiding active. No apps hidden.</div>`;
      return;
    }
    const rows = lines.map(l => {
      const [name, stateRaw] = l.split("\t");
      const s = (stateRaw || "").trim();
      // Every string here is one `nomount uid list` really emits. `/unreachable/`
      // used to be in the "gone" set and nothing has ever produced it.
      //
      // The default is "unknown", not "live": a state this ladder does not recognise is
      // something we cannot classify, and calling it a hidden app is the one wrong answer
      // that matters -- it tells you an app is hidden when nobody has established that.
      // `live` is matched positively instead; state_of() emits exactly "live",
      // "saved, not applied" or "engine unreadable".
      let cls = "unknown";
      if (/unread/.test(s) || /did not answer/.test(s)) cls = "unknown";
      else if (/not installed/.test(s) ||
          /no match/.test(s) || /invalid glob/.test(s)) cls = "gone";
      else if (/not applied/.test(s)) cls = "pending";
      else if (/not saved/.test(s)) cls = "drift";
      else if (/\blive\b/.test(s)) cls = "live";
      const uidM = s.match(/uid (\d+)/);
      const viaM = s.match(/^via (\S+)/);
      // A DenyList row is KernelSU's setting, not an entry in this list: there is nothing
      // here to remove, and `uid unblock KernelSU` answered ok while the app stayed hidden.
      const viaKsu = /^via KernelSU DenyList/.test(s);
      const target = viaM ? viaM[1]
        : (/^uid \d+$/.test(name) ? (uidM ? uidM[1] : name) : name);
      const xTitle = viaM ? `Remove ${viaM[1]}, the rule hiding this app` : "Unhide";
      const actionable = !viaKsu && UID_TARGET_RE.test(target);
      const covIdx = s.indexOf(" \u00b7 also covered by ");
      const sHead = covIdx === -1 ? s : s.slice(0, covIdx);
      const sCov  = covIdx === -1 ? "" : s.slice(covIdx + 3);
      const save = cls === "drift" && actionable
        ? `<button class="bx save" title="Save so it survives reboot" data-act="save" data-nmt="${esc(target)}">💾</button>` : "";
      const apply = cls === "pending"
        ? `<button class="act sec u-btn-tight" data-act="apply" data-nmt="${esc(target)}">Apply now</button>` : "";
      return { active: cls === "live" || cls === "pending" || cls === "drift",
               hiding: cls === "live" || cls === "drift",
               unknown: cls === "unknown",
               glob: /[*]/.test(name) || /^glob\b/.test(s),
               key: uidM ? uidM[1] : name,
               html: `<div class="blk ${cls}">
        <span class="dot"></span>
        <span class="bmid">
          <span class="btop"><span class="bn">${esc(name)}</span><span class="bs">${esc(sHead)}</span></span>
          ${sCov ? `<span class="bcov">${esc(sCov)}</span>` : ""}
        </span>
        ${save}
        ${apply}
        ${actionable ? `<button class="bx" title="${esc(xTitle)}" aria-label="${esc(xTitle)}" data-act="unblock" data-nmt="${esc(target)}">✕</button>` : ""}
        ${viaKsu ? `<span class="bks">set in KernelSU</span>` : ""}
      </div>` };
    }).concat(diag.map(function (l) {
      return {
        active: false, hiding: false, unknown: true, key: l,
        html: `<div class="blk unknown"><span class="dot"></span><span class="bmid">` +
              `<span class="btop"><span class="bn">${esc(l)}</span></span></span></div>`,
      };
    }));
    const active = rows.filter(function (x) { return x.active; });
    const unknown = rows.filter(function (x) { return x.unknown; });
    const waiting = rows.filter(function (x) { return !x.active && !x.unknown; });
    const hiding = new Set(rows.filter(function (x) { return x.hiding; })
                               .map(function (x) { return x.key; })).size;
    const htmlOf = function (a) { return a.map(function (x) { return x.html; }).join(""); };
    if (uc) uc.textContent = unknown.length ? "?" : String(hiding);
    HIDDEN_APPS = unknown.length ? -1 : hiding;
    paintHideLine();
    box.innerHTML =
      (active.length ? `<div class="blk-head">Hidden apps · ${hiding}</div>` + htmlOf(active) : "") +
      (unknown.length ? `<div class="blk-head">Could not be checked · ${unknown.length}</div>` +
        `<div class="blk-sub">These are saved, but the engine did not answer, so whether they are
          in force right now is unknown.</div>` + htmlOf(unknown) : "") +
      (waiting.length ? `<div class="blk-head">Waiting · ${waiting.length}</div>` +
        `<div class="blk-sub">${waiting.some(function (x) { return x.glob; })
          ? "Nothing installed matches these yet. A pattern keeps watching, so an app installed " +
            "later is hidden the moment it appears."
          : "These apps are not installed. Each is hidden as soon as it is."}</div>` +
        htmlOf(waiting) : "");
  }

  document.getElementById("blocked").addEventListener("click", ev => {
    const b = ev.target.closest("button[data-act]");
    if (!b) return;
    const t = b.getAttribute("data-nmt") || "";
    if (!UID_TARGET_RE.test(t)) { toast("That entry has characters nomount won't take", "bad"); return; }
    const act = b.getAttribute("data-act");
    if (act === "save") saveOne(t, b);
    else if (act === "apply") applyNow(b);
    else unblockOne(t, b);
  });
  async function applyNow(btn) {
    const done = busy(btn, "Applying...");
    const r = await nm("uid apply");
    done();
    toast(r.errno === 0 ? ((r.stdout || "").trim().split("\n").pop() || "Applied") : failText(r),
          r.errno === 0 ? "ok" : "bad");
    refreshBlocked();
  }
  function usPickFrom(row) {
    if (!row) return;
    const t = row.getAttribute("data-nmt") || "";
    if (!UID_TARGET_RE.test(t)) { toast("That entry has characters nomount won't take", "bad"); return; }
    usPick(t);
  }
  document.getElementById("usList").addEventListener("click", ev => {
    usPickFrom(ev.target.closest("[data-act='uspick']"));
  });
  document.getElementById("usList").addEventListener("keydown", ev => {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    const row = ev.target.closest("[data-act='uspick']");
    if (!row) return;
    ev.preventDefault();
    usPickFrom(row);
  });
  var _pkgsLoaded = false, _pkgs = [], _pkgSel = -1;
  async function loadPkgList() {
    if (_pkgsLoaded) return;
    const r = await exec("pm list packages -3 -U 2>/dev/null | sort");
    _pkgs = (r.stdout || "").split("\n").map(function (l) {
      const m = l.match(/^package:(\S+)\s+uid:(\d+)/);
      return m ? { name: m[1], uid: m[2] } : null;
    }).filter(Boolean);
    if (_pkgs.length) _pkgsLoaded = true;
  }
  function pkgHide() { const d = $("pkgdd"); d.classList.remove("show"); d.innerHTML = ""; _pkgSel = -1; }
  function pkgBlur() { setTimeout(pkgHide, 130); }
  function pkgFilter() {
    const q = ($("uid").value || "").trim().toLowerCase();
    const d = $("pkgdd"); _pkgSel = -1;
    if (!_pkgs.length) { pkgHide(); return; }
    const matches = q
      ? _pkgs.filter(function (p) { return p.name.toLowerCase().indexOf(q) !== -1 || p.uid.indexOf(q) !== -1; })
      : _pkgs;
    if (!matches.length) { d.innerHTML = '<div class="none">No matching installed app</div>'; d.classList.add("show"); return; }
    const head = '<div class="pkghead">' + matches.length + ' app' + (matches.length > 1 ? 's' : '') +
                 (q ? ' match' : '') + ' · type to filter</div>';
    d.innerHTML = head + matches.map(function (p) {
      return '<div class="opt" data-nm="' + esc(p.name) + '" data-act-down="pkgPick">' +
             '<span class="pn">' + esc(p.name) + '</span>' +
             '<span class="pu">uid ' + esc(p.uid) + '</span></div>';
    }).join("");
    d.classList.add("show");
  }
  function pkgPick(el) { $("uid").value = el.getAttribute("data-nm"); pkgHide(); }
  function pkgKey(e) {
    const d = $("pkgdd"); if (!d.classList.contains("show")) return;
    const opts = d.querySelectorAll(".opt");
    if (e.key === "Escape") { pkgHide(); return; }
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!opts.length) return;
      _pkgSel = (_pkgSel + (e.key === "ArrowDown" ? 1 : -1) + opts.length) % opts.length;
      opts.forEach(function (o, i) { o.classList.toggle("sel", i === _pkgSel); });
      opts[_pkgSel].scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter" && _pkgSel >= 0 && opts[_pkgSel]) {
      e.preventDefault(); pkgPick(opts[_pkgSel]);
    }
  }
  const ISO_MODES = {
    both:      "Hiding covers every isolated process.",
    appzygote: "Hiding covers the app-zygote pool only.",
    platform:  "Hiding covers the platform pool (99000-99999) only.",
    off:       "Isolated processes are not hidden from.",
  };
  // Pool bits, as `nomount uid isolated` numbers them.
  const ISO_POOLS = { both: 3, appzygote: 1, platform: 2, off: 0 };
  let ISO_MODE = null;
  function isoPaint(mode, note, bad) {
    const seg = $("isoSeg"), st = $("isoState");
    const known = Object.prototype.hasOwnProperty.call(ISO_MODES, mode);
    ISO_MODE = known ? mode : null;
    seg.classList.toggle("unknown", !known);
    seg.querySelectorAll(".seg-b").forEach(function (b) {
      const on = known && b.dataset.v === mode;
      b.classList.toggle("on", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
    st.textContent = note || (known ? ISO_MODES[mode] : "");
    st.classList.toggle("bad", !!bad);
  }
  async function refreshIsolated() {
    if (!(await ruleDump()).ok) {
      isoPaint(null, "Engine not responding. This is the saved policy, not what the kernel is doing.", true);
      return;
    }
    const r = await nm("uid isolated");
    const m = (r.stdout || "").trim().match(/^(both|appzygote|platform|off)/);
    if (r.errno === 0 && m) isoPaint(m[1]);
    else isoPaint(null, "Could not read the saved policy.", true);
  }
  async function setIsolated(mode) {
    // Unknown counts as the default, so any narrowing asks.
    const dropped = ISO_POOLS[ISO_MODE || "both"] & ~(ISO_POOLS[mode] || 0);
    if (dropped && !(await confirmAction(
      "Stop hiding from the " + (dropped === 3 ? "app-zygote and platform pools"
        : dropped === 1 ? "app-zygote pool" : "platform pool") + "?",
      "Isolated services your hidden apps run there see your injected files again the moment " +
      "they next look. Detectors often run as one.",
      "Stop hiding"))) return;
    const seg = $("isoSeg");
    const btns = Array.prototype.slice.call(seg.querySelectorAll(".seg-b"));
    btns.forEach(function (b) { b.disabled = true; });
    try {
      const r = await nm(`uid isolated ${mode}`);
      if (r.errno === 0) {
        toast((r.stdout || "").replace(/^ok:/, "").trim() || "Updated", "ok");
        isoPaint(mode);
      } else {
        toast("Failed: " + (r.stderr || "error"), "bad");
        await refreshIsolated();
      }
    } finally {
      btns.forEach(function (b) { b.disabled = false; });
    }
  }

  let KSU_STATE = null, KSU_COVERS = null;
  function ksuPaint(state, note, bad) {
    const seg = $("ksuSeg"), st = $("ksuState");
    const known = state === "on" || state === "off";
    KSU_STATE = known ? state : null;
    seg.classList.toggle("unknown", !known);
    seg.querySelectorAll(".seg-b").forEach(function (b) {
      const on = known && b.dataset.v === state;
      b.classList.toggle("on", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
    st.textContent = note || "";
    st.classList.toggle("bad", !!bad);
  }
  async function refreshKsuSource() {
    KSU_COVERS = null;
    const r = await nm("uid ksu");
    if (r.errno !== 0) {
      ksuPaint(null, "Could not read the saved setting.", true);
      return;
    }
    const out = r.stdout || "";
    // "unknown" (uidhide.conf unreadable) is neither: lighting Ignore said the opposite of
    // what the CLI does with an unreadable setting.
    const setting = out.match(/follow KernelSU DenyList\t(on|off)\b/);
    if (!setting) {
      ksuPaint(null, "Could not read the saved setting.", true);
      return;
    }
    const on = setting[1] === "on";
    if (/KernelSU driver\s+no answer/.test(out)) {
      ksuPaint(on ? "on" : "off",
               on ? "Followed, but no driver answered." : "No KernelSU driver.",
               on);
      return;
    }
    const cov = out.match(/DenyList covers\s+(\d+) of (\d+)/);
    const dflt = /umount modules by default"?\s+ON/.test(out);
    let note = "";
    if (cov) {
      KSU_COVERS = parseInt(cov[1], 10);
      // Membership is not hiding: count the apps the CLI reports live.
      const live = (out.match(/· live\b/g) || []).length;
      note = !on
        ? `${cov[1]} of ${cov[2]} apps listed, not followed.`
        : live === parseInt(cov[1], 10)
          ? `Hiding from ${live} of ${cov[2]} apps.`
          : `${cov[1]} of ${cov[2]} apps listed, ${live} hidden right now.`;
    } else if (/DenyList covers\s+unknown/.test(out)) {
      note = "Package list unreadable, coverage unknown.";
    }
    if (dflt) note += " ⚠ Global umount-by-default is on.";
    ksuPaint(on ? "on" : "off", note.trim(), on && dflt);
  }
  async function setKsuSource(state) {
    // Unknown counts as following: Ignore stays clickable before the first read lands.
    if (state === "off" && KSU_STATE !== "off" && KSU_COVERS !== 0 && !(await confirmAction(
      "Stop following the KernelSU DenyList?",
      (KSU_COVERS !== null
        ? "It covers " + KSU_COVERS + " app" + (KSU_COVERS === 1 ? "" : "s") + " right now. "
        : "") +
      "Every app it covers that is not also on your own hide list sees your injected files " +
      "again the moment it next looks.",
      "Stop following"))) return;
    const seg = $("ksuSeg");
    const btns = Array.prototype.slice.call(seg.querySelectorAll(".seg-b"));
    btns.forEach(function (b) { b.disabled = true; });
    try {
      let r = await nm(`uid ksu ${state}`);
      // The refusal names --force; offer it instead of leaving the user a flag to type.
      if (r.errno !== 0 && state === "on" && /--force/.test(r.stderr || "") && (await confirmAction(
        "Follow anyway?",
        ((r.stderr || "").replace(/^Error:\s*/, "").split("\n")[0]).replace(/,? or pass --force.*$/, "."),
        "Follow anyway (hides from every app)"))) {
        r = await nm("uid ksu on --force");
      }
      if (r.errno === 0) {
        toast((r.stdout || "").replace(/^ok:/, "").trim() || "Updated", "ok");
        await refreshKsuSource();
        await refreshBlocked();
      } else {
        toast((r.stderr || "error").split("\n")[0], "bad");
        await refreshKsuSource();
      }
    } finally {
      btns.forEach(function (b) { b.disabled = false; });
    }
  }

  const US = new Map();
  let usShown = false;
  const US_REASONS = {
    detector:       { label: "known detector",   cls: "r-det",  pick: true },
    "queries-root": { label: "looks for root",   cls: "r-qr",   pick: true },
    "su-perm":      { label: "wants superuser",  cls: "r-su",   pick: false },
    "queries-all":  { label: "enumerates apps",  cls: "r-qa",   pick: false },
  };
  function usParse(out) {
    (out || "").split("\n").forEach(function (l) {
      const [pkg, raw] = l.replace(/\r/g, "").split("\t");
      if (!pkg || !raw) return;
      const reasons = raw.trim().split(",").filter(Boolean);
      const prev = US.get(pkg);
      const pick = reasons.some(function (r) { return US_REASONS[r] && US_REASONS[r].pick; });
      US.set(pkg, { reasons: reasons, pick: prev ? prev.pick : pick });
    });
  }
  async function uidScan(btn) {
    const done = busy(btn, "Scanning...");
    const r = await exec("sh /data/adb/modules/meta-nomount/uidscan.sh");
    if (r.errno !== 0) {
      done();
      toast("Scan did not run: " +
            (((r.stderr || "").trim().split("\n")[0]) || "the script failed"), "bad");
      return;
    }
    const degraded = /no detector inventory/i.test(r.stderr || "");
    // uidscan.sh prints its previous cache when pm lists nothing; that is not a fresh scan.
    const reused = /keeping the previous cache/i.test(r.stderr || "");
    if (!reused) {
      // A fresh scan replaces the old one, so an app uninstalled since drops out; a pick
      // the user made carries over for an app still listed.
      const picks = new Map([...US].map(function ([p, e]) { return [p, e.pick]; }));
      US.clear();
      usParse(r.stdout);
      US.forEach(function (e, p) { if (picks.has(p)) e.pick = picks.get(p); });
    } else {
      usParse(r.stdout);
    }
    const cur = await nm("uid list");
    (cur.stdout || "").split("\n").forEach(function (l) {
      const name = l.split("\t")[0].trim();
      if (name && US.has(name)) US.delete(name);
    });
    done();
    if (!usShown) usToggle($("usShow"));
    usRender();
    const note = (degraded ? " (by manifest only; the detector name list was unavailable)" : "") +
      (reused ? " (from the last scan; this one could not list packages)" : "");
    toast(
      US.size ? `${US.size} candidate(s)${note}` : `Nothing worth hiding found${note}`,
      US.size ? "ok" : ""
    );
  }
  function usToggle(btn) {
    usShown = !usShown;
    $("usList").classList.toggle("u-hide", !(usShown));
    btn.classList.remove("u-hide");
    btn.textContent = usShown ? "Collapse" : "Show candidates";
  }
  function usPick(pkg) {
    const e = US.get(pkg); if (!e) return;
    e.pick = !e.pick; usRender();
  }
  function usRender() {
    const box = $("usList");
    $("usShow").classList.toggle("u-hide", !(US.size));
    if (!US.size) {
      box.innerHTML = '<div class="blk-none">Nothing left to pick. Scan again after installing apps.</div>';
      return;
    }
    const order = ["detector", "queries-root", "su-perm", "queries-all"];
    const rank = (e) => Math.min.apply(null, e.reasons.map(function (r) {
      const i = order.indexOf(r); return i < 0 ? 9 : i;
    }));
    const rows = [...US.entries()].sort(function (a, b) {
      return rank(a[1]) - rank(b[1]) || a[0].localeCompare(b[0]);
    }).map(function ([pkg, e]) {
      const chips = e.reasons.map(function (r) {
        const d = US_REASONS[r] || { label: r, cls: "" };
        return `<span class="rch ${d.cls}">${esc(d.label)}</span>`;
      }).join("");
      return `<div class="usrow${e.pick ? " on" : ""}" data-act="uspick" data-nmt="${esc(pkg)}"
        role="checkbox" tabindex="0" aria-checked="${e.pick ? "true" : "false"}"
        aria-label="${esc(pkg)}">
        <span class="uscb">${e.pick ? "✓" : ""}</span>
        <span class="usn">${esc(pkg)}</span>
        <span class="usr">${chips}</span>
      </div>`;
    }).join("");
    const n = [...US.values()].filter(function (e) { return e.pick; }).length;
    box.innerHTML = `<div class="blk-head">Candidates · ${US.size}</div>${rows}
      <div class="usfoot">
        <button class="act primary" data-act="usApply"${n ? "" : " disabled"}>Hide ${n} selected</button>
        <span class="presethint">Picked by default: known detectors and apps that look for a root
          manager. Apps that merely request superuser are left unpicked - those are usually your own
          root tools, and hiding shows them the stock tree instead of your module content.</span>
      </div>`;
  }
  async function usApply(btn) {
    const all = [...US.entries()].filter(function ([, e]) { return e.pick; }).map(function ([p]) { return p; });
    // Every other route into `uid block` validates against UID_TARGET_RE first. This one
    // took the US map's keys straight from uidscan.sh's stdout and only shq()'d them --
    // which makes a name shell-safe but cannot stop a leading "-" being read as a FLAG by
    // `nomount uid block`. Quoting is not the fix for that; the allowlist is, and this
    // was the single path missing it.
    const picks = all.filter(function (p) { return UID_TARGET_RE.test(p); });
    const skipped = all.length - picks.length;
    if (!picks.length) {
      if (skipped) toast(skipped + " name(s) rejected by the name check", "bad");
      return;
    }
    const done = busy(btn, "Hiding...");
    const b = await bin();
    const nmClient = b.replace(/nomount$/, "nm");
    // `export`, not a VAR=val prefix: a prefix applies only to the FIRST command of a
    // ";"-separated list, so picks 2..N ran without NM_BIN set at all.
    const r = await exec(`export NM_BIN=${shq(nmClient)}; ` +
               picks.map(function (p) { return `${shq(b)} uid block ${shq(p)}`; }).join("; "));
    const after = await nm("uid list");
    // Correctness here rests entirely on reading the list back. If THAT failed, every
    // pick counts as failed and the toast says "0 hidden, N failed" -- when the blocks
    // may all have landed. Say what is actually known instead.
    if (after.errno !== 0) {
      done();
      refreshBlocked();
      toast("Applied, but the hide list could not be read back, so this cannot confirm which", "bad");
      return;
    }
    if (r.errno !== 0) {
      // A timeout here means the run was cut off mid-list, so the readback below is a
      // sample of a half-finished pass rather than a result.
      toast("The hide run did not finish; counts below may be partial", "bad");
    }
    const listed = {};
    (after.stdout || "").split("\n").forEach(function (l) {
      const n = (l.split("\t")[0] || "").trim();
      if (n) listed[n] = 1;
    });
    let ok = 0, bad = 0;
    picks.forEach(function (p) {
      if (listed[p]) { ok++; US.delete(p); } else bad++;
    });
    done();
    usRender();
    refreshBlocked();
    const tail = skipped ? `, ${skipped} rejected by the name check` : "";
    toast(bad || skipped ? `${ok} hidden, ${bad} failed${tail}` : `${ok} app(s) hidden`,
          bad || skipped ? "bad" : "ok");
  }
  async function addGlobs(btn) {
    const done = busy(btn, "Adding...");
    const r = await nm("uid preset detectors --globs");
    if (r.errno === 0) toast((r.stdout || "").replace(/^preset /, "").trim() || "Added", "ok");
    else toast("Failed: " + (r.stderr || "error"), "bad");
    done();
    refreshBlocked();
  }

  async function unblockOne(target, btn) {
    if (!(await confirmAction(
      "Stop hiding " + target + "?",
      target.indexOf("*") >= 0
        ? "That entry is a pattern. Every app it matches stops being hidden, including any that " +
          "install later, and the pattern itself is deleted from your list."
        : "This app sees your injected files again the moment it next looks, and the entry is " +
          "removed from your list.",
      "Stop hiding"))) return;
    btn.disabled = true;
    const r = await nm(`uid unblock ${shq(target)}`);
    const still = ((r.stdout || "") + "\n" + (r.stderr || ""))
      .split("\n").find(l => /stays hidden/.test(l));
    if (r.errno === 0 && still) toast(still.replace(/^ok:\s*/, ""), "bad");
    else if (r.errno === 0) toast((r.stdout || "").replace(/^ok:\s*/, "").trim() || `${target} unhidden`, "ok");
    else toast(failText(r), "bad");
    refreshBlocked();
  }
  async function saveOne(target, btn) {
    btn.disabled = true;
    const r = await nm(`uid block ${shq(target)}`);
    if (r.errno === 0) toast((r.stdout || "").replace(/^ok:\s*/, "").trim() || `${target} saved`, "ok");
    else toast(failText(r), "bad");
    refreshBlocked();
  }

  function setExp(h) {
    if (h) h.setAttribute("aria-expanded", h.classList.contains("open") ? "true" : "false");
  }
