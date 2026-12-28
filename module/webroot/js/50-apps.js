  "use strict";

  const UID_TARGET_RE = /^[A-Za-z0-9._*]+$/;
  const PKG_RE = /^[A-Za-z]\w*(?:\.[A-Za-z]\w*)+$/;
  // App names from the manager (ksu.getPackagesInfo). Without that call, or for an app it
  // does not know, the package name is shown alone. A name is the app's own text: control and
  // direction characters go, and every use is escaped.
  const LABELS = Object.create(null);
  function loadLabels(pkgs) {
    const want = pkgs.filter(function (p) { return PKG_RE.test(p) && !(p in LABELS); });
    if (!want.length || !KSU || typeof KSU.getPackagesInfo !== "function") return;
    let known = false;
    try {
      JSON.parse(KSU.getPackagesInfo(JSON.stringify(want))).forEach(function (a) {
        if (a && !a.error && a.packageName) known = true;
        const l = String((a && !a.error && a.appLabel) || "")
          .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, " ")
          .replace(/\s+/g, " ").trim().slice(0, 60);
        if (l && l !== a.packageName) LABELS[a.packageName] = l;
      });
    } catch (e) {}
    if (NAMED) return;
    want.forEach(function (p) { NO_LABEL.add(p); });
    if (known) namesCame();
    else retryLabels();
  }
  // KernelSU Next loads its app list after the page opens: until then it knows no name and every
  // icon fails. Asked again more and more slowly for two minutes, and anew when the page comes back.
  const NO_LABEL = new Set();
  let NAMED = false, _labelT = 0, _labelTries = 0;
  function labelWait(n) { return n < 5 ? 1000 : n < 10 ? 3000 : n < 30 ? 5000 : 0; }
  function retryLabels() {
    if (_labelT || document.hidden) return;
    const ms = labelWait(_labelTries);
    $("nonames").hidden = !!ms;
    if (!ms) return;
    _labelTries++;
    _labelT = setTimeout(function () {
      _labelT = 0;
      loadLabels([...NO_LABEL]);
    }, ms);
  }
  document.addEventListener("visibilitychange", function () {
    clearTimeout(_labelT);
    _labelT = 0;
    if (document.hidden || NAMED || !NO_LABEL.size) return;
    _labelTries = 0;
    loadLabels([...NO_LABEL]);
  });
  // Fills the rows in place: a redraw would move a list that is open or being typed in.
  function namesCame() {
    NAMED = true;
    clearTimeout(_labelT);
    $("nonames").hidden = true;
    loadLabels([...NO_LABEL]);
    sortPkgs();
    NO_ICON.clear();
    document.querySelectorAll(".ai[data-ic]").forEach(function (b) {
      const pkg = b.getAttribute("data-ic"), row = b.parentElement;
      const name = LABELS[pkg] && row.querySelector(".bn, .pn, .usn");
      if (!name) return;
      name.innerHTML = appName(pkg);
      if (row.hasAttribute("aria-label")) row.setAttribute("aria-label", LABELS[pkg] + " " + pkg);
    });
    watchIcons(document);
    // A search from before the names may have found nothing.
    const d = $("pkgdd");
    if (d.classList.contains("show") && !d.querySelector(".opt")) pkgFilter();
  }
  function appName(pkg) {
    const l = LABELS[pkg];
    return l ? esc(l) + `<span class="apk">${esc(pkg)}</span>` : esc(pkg);
  }
  // The manager serves an app's icon at ksu://icon/<package>. One that does not leaves the
  // plain box, and only rows on screen ask.
  const NO_ICON = new Set();
  function appIcon(pkg) {
    return '<span class="ai" aria-hidden="true"' + (PKG_RE.test(pkg) ? ' data-ic="' + esc(pkg) + '"' : "") + "></span>";
  }
  function loadIcon(box) {
    const pkg = box.getAttribute("data-ic") || "";
    if (!PKG_RE.test(pkg) || NO_ICON.has(pkg)) return;
    const img = new Image(), early = !NAMED;
    img.alt = "";
    img.addEventListener("load", function () { box.replaceChildren(img); });
    img.addEventListener("error", function () { if (!early || !NAMED) NO_ICON.add(pkg); });
    img.src = "ksu://icon/" + pkg;
  }
  const ICON_SEEN = !KSU || typeof IntersectionObserver !== "function" ? null
    : new IntersectionObserver(function (seen) {
        seen.forEach(function (e) {
          if (!e.isIntersecting) return;
          ICON_SEEN.unobserve(e.target);
          loadIcon(e.target);
        });
      });
  function watchIcons(root) {
    if (ICON_SEEN) root.querySelectorAll(".ai[data-ic]:empty").forEach(function (b) { ICON_SEEN.observe(b); });
  }
  // `uid block` names an installed app it just hid this way; a saved-only or glob entry does not.
  // "already hidden" counts when an earlier line of the same run hid that appid (a shared uid),
  // or for any line when `saved` asks what was saved rather than what changed.
  function justHidden(out, saved) {
    const hid = [], ids = [];
    String(out || "").split("\n").forEach(function (l) {
      const m = l.match(/^ok: (\S+) \(uid (\d+)\) (already )?hidden\b/);
      if (!m || !PKG_RE.test(m[1]) || hid.indexOf(m[1]) >= 0) return;
      const id = Number(m[2]) % 100000;
      if (m[3] && !saved && ids.indexOf(id) < 0) return;
      ids.push(id); hid.push(m[1]);
    });
    return hid;
  }
  // A running app keeps the files it opened and the verdict it reached, so hiding alone
  // looks like it did nothing until the app restarts. Only on the user's tap.
  async function offerRestart(pkgs, shown) {
    const list = (pkgs || []).filter(function (p) { return UID_TARGET_RE.test(p) && PKG_RE.test(p); });
    if (!list.length) return;
    const one = list.length === 1;
    if (!(await confirmAction(
      shown ? list[0] + " is shown until reboot" : one ? list[0] + " is hidden" : list.length + " apps are hidden",
      shown ? "If it is open, it keeps what it already saw until it restarts." :
      (one ? "It now sees the stock ROM, so your module changes don't apply inside it. If it is " +
             "open, it keeps what it already saw until it restarts."
           : "They now see the stock ROM, so your module changes don't apply inside them. Any " +
             "that are open keep what they already saw until they restart.\n\n" + list.join("\n")),
      one ? "Restart app" : "Restart these apps", "ok", "Not now"))) return;
    restartApps(list);
  }
  async function restartApps(list) {
    const one = list.length === 1;
    const r = await exec("export PATH=/system/bin:/system/xbin:/vendor/bin; rc=0; " +
      list.map(function (p) { return `am force-stop ${shq(p)} || rc=1`; }).join("; ") + "; ( exit $rc )");
    if (r.errno === 0) toast(one ? "Closed. It starts fresh the next time you open it."
                                 : "Closed. They start fresh the next time you open them.", "ok");
    else toast("Could not restart: " + (((r.stderr || "").trim().split("\n")[0]) || "am failed"), "bad");
  }
  // Package names the engine hides now, or null when that could not be read.
  async function liveHides() {
    const r = await nm("uid list");
    if (r.errno !== 0 || /engine unreadable/.test(r.stdout || "")) return null;
    const out = new Set();
    (r.stdout || "").split("\n").forEach(function (l) {
      const c = l.split("\t");
      if (/(^|· )live\b/.test(c.slice(1).join("\t"))) out.add(c[0].trim());
    });
    return out;
  }
  async function offerRestartNew(before) {
    const after = before && await liveHides();
    if (after) offerRestart([...after].filter(function (p) { return !before.has(p); }));
  }
  // Undo of an unhide: the same entry, a pattern as the pattern. --force, because an entry that
  // was on the list was accepted when it went on.
  async function hideAgain(target) {
    markDirty();
    const r = await nm(`uid block ${shq(target)} --force`);
    toast(r.errno === 0 ? "Hidden again" : "Could not undo. " + failText(r), r.errno === 0 ? "ok" : "bad");
    refreshBlocked();
    refreshKsuSource();
    if (r.errno === 0) offerRestart(justHidden(r.stdout).filter(function (p) { return p === target; }));
  }
  function unhidden(target, r) {
    const still = ((r.stdout || "") + "\n" + (r.stderr || ""))
      .split("\n").find(l => /\bstays? hidden\b/.test(l));
    // Nothing came off the list, so there is nothing to put back.
    if (/\bwas not in the hide list\b/.test(r.stdout || "")) {
      toast((still || r.stdout || "").replace(/^ok:\s*/, "").trim(), still ? "bad" : "ok");
      return;
    }
    toastUndo(still ? still.replace(/^ok:\s*/, "") : "Removed " + (LABELS[target] || target),
      still ? "bad" : "ok", function () { hideAgain(target); });
  }
  async function uidOp(op, btn) {
    // op reaches the command line unquoted, so only the two literal ops pass.
    if (op !== "block" && op !== "unblock") return;
    if (op === "block" && PICKS.size) { hidePicks(btn); return; }
    if (PICKS.size > 1) { toast("Tick one app to unhide, or tap ✕ on its row", "bad"); return; }
    const v = PICKS.size ? [...PICKS][0] : $("uid").value.trim();
    if (!v) { toast("Enter a package name, e.g. com.bank.app", "bad"); return; }
    if (!UID_TARGET_RE.test(v)) { toast("Letters, digits, dots, underscores, and * for a pattern", "bad"); return; }
    if (op === "unblock" && !(await confirmAction(
      "Stop hiding " + v + "?",
      v.indexOf("*") >= 0
        ? "That entry is a pattern. Every app it matches stops being hidden, including any that " +
          "install later, and the pattern itself is deleted from your list."
        : "This app sees your injected files again the moment it next looks, and the entry is " +
          "removed from your list.",
      "Stop hiding"))) return;
    const done = busy(btn, op === "block" ? "Hiding..." : "Unhiding...");
    markDirty();
    const listed = HIDE_NAMES && HIDE_NAMES.has(v);
    const r = await nm(`uid ${op} ${shq(v)}`);
    // The row's Unhide already reads this line: a glob or the DenyList still covering the
    // app exits 0, and a green toast there says the opposite of what happened.
    const still = op === "unblock" && ((r.stdout || "") + "\n" + (r.stderr || ""))
      .split("\n").find(l => /\bstays? hidden\b/.test(l));
    if (r.errno === 0 && op === "unblock" && listed) {
      unhidden(v, r);
      refreshBlocked();
      refreshKsuSource();
    } else if (r.errno === 0 && still) {
      toast(still.replace(/^ok:\s*/, ""), "bad");
      refreshBlocked();
      refreshKsuSource();
    } else if (r.errno === 0) {
      toast((r.stdout || "").replace(/^ok:\s*/, "").trim() || `${v} ${op === "block" ? "hidden" : "unhidden"}`, "ok");
      if (op === "block") $("uid").value = "";
      refreshBlocked();
      refreshKsuSource();
    } else {
      toast("Failed: " + (r.stderr || "error"), "bad");
    }
    done();
    if (op === "unblock" && r.errno === 0) PICKS.clear();
    paintPicks();
    if (r.errno === 0 && op === "block" && v.indexOf("*") < 0) {
      offerRestart(justHidden(r.stdout).filter(function (p) { return p === v; }));
    }
  }
  // `uid list`'s state column (handlers.rs) in the user's words. A closed set, so the row can be
  // translated; anything not listed here is shown as printed.
  const HIDE_WORDS = {
    "live": "active",
    "saved, not applied": "saved · tap Apply",
    "shown until reboot": "shown until reboot",
    "live, not saved": "active · not saved",
    "engine unreadable": "not checked",
    "not installed": "not installed",
    "glob · no match": "pattern · no app matches yet",
    "glob · package map unreadable": "pattern · app list unreadable",
    "followed, but the kernel did not answer this time": "followed · KernelSU did not answer",
    "followed, but the installed-package map could not be read, so which apps it covers cannot be listed":
      "followed · app list unreadable",
    "unknown - uidhide.conf could not be read, so whether it is followed is unknown and nothing below accounts for the apps it covers":
      "settings unreadable",
    "engine unreadable - cannot say what the kernel is hiding": "engine did not answer",
  };
  const HIDE_PREFIX = [[/^invalid glob: /, "pattern refused: "], [/^unresolved - /, "could not resolve: "]];
  function hideWords(s) {
    if (Object.prototype.hasOwnProperty.call(HIDE_WORDS, s)) return HIDE_WORDS[s];
    for (let i = 0; i < HIDE_PREFIX.length; i++) {
      if (HIDE_PREFIX[i][0].test(s)) return s.replace(HIDE_PREFIX[i][0], HIDE_PREFIX[i][1]);
    }
    // [via <entry> · ]uid N · <state>
    const m = s.match(/^(?:via (.+?) · )?uid (\d+) · (.+)$/);
    if (!m || !Object.prototype.hasOwnProperty.call(HIDE_WORDS, m[3])) return s;
    const via = m[1] && m[1] !== "KernelSU DenyList" ? " · via " + m[1] : "";
    return HIDE_WORDS[m[3]] + via + " · uid " + m[2];
  }
  // Every name `uid list` printed, for the KernelSU banner: an app already on the list is
  // waiting on Apply, not missing. null when the list could not be read.
  let HIDE_NAMES = null;
  // App IDs of the same rows: one row can stand for several packages.
  let HIDE_IDS = new Set();
  async function refreshBlocked() {
    const box = $("blocked");
    const r = await nm("uid list");
    if (r.errno !== 0) {
      const uc0 = $("uidchip");
      if (uc0) uc0.textContent = "?";
      HIDDEN_APPS = -1;
      HIDE_NAMES = null;
      paintHideLine();
      paintKsuGap();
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
    // One that is not installed has no name to wait for.
    loadLabels(lines.filter(function (l) { return !/\tnot installed/.test(l); })
      .map(function (l) { return l.split("\t")[0].trim(); }));
    HIDE_NAMES = new Set(lines.map(function (l) { return l.split("\t")[0].trim(); }));
    HIDE_IDS = new Set(lines.map(function (l) { return (l.match(/\buid (\d+)/) || [])[1]; })
      .filter(Boolean).map(function (u) { return Number(u) % 100000; }));
    paintKsuGap();
    if (none && uc) uc.textContent = "0";
    if (none) {
      HIDDEN_APPS = 0;
      paintHideLine();
      box.innerHTML = `<div class="blk-none">No apps hidden yet.</div>`;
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
      else if (/shown until reboot/.test(s)) cls = "paused";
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
        ? `<button class="act u-btn-tight" data-act="apply" data-nmt="${esc(target)}">Apply now</button>` : "";
      const pause = cls === "live" && PKG_RE.test(name)
        ? `<button class="bx eye" title="Show until reboot" aria-label="Show until reboot" data-act="pause" data-nmt="${esc(name)}"${s.indexOf("KernelSU DenyList") >= 0 ? ' data-ksu="1"' : ""}>` +
          `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></button>` : "";
      const resume = cls === "paused"
        ? `<button class="act u-btn-tight" data-act="resume" data-nmt="${esc(name)}">Hide again</button>` : "";
      const why = PKG_RE.test(name) && /^(live|paused|pending|drift)$/.test(cls)
        ? `<button class="bwhy" data-act="why" data-nmt="${esc(name)}">Still finds root?</button>` : "";
      return { paused: cls === "paused",
               active: cls === "live" || cls === "pending" || cls === "drift",
               pending: cls === "pending",
               hiding: cls === "live" || cls === "drift",
               unknown: cls === "unknown",
               glob: /[*]/.test(name) || /^glob\b/.test(s),
               key: uidM ? uidM[1] : name,
               html: `<div class="blk ${cls}">
        <span class="dot"></span>
        ${appIcon(name)}
        <span class="bmid">
          <span class="btop"><span class="bn">${appName(name)}</span><span class="bs">${esc(hideWords(sHead))}</span></span>
          ${sCov ? `<span class="bcov">${esc(sCov)}</span>` : ""}
          ${apply}${resume}${why}
        </span>
        ${save}
        ${pause}
        ${actionable ? `<button class="bx" title="${esc(xTitle)}" aria-label="${esc(xTitle)}" data-act="unblock" data-nmt="${esc(target)}">✕</button>` : ""}
        ${viaKsu && cls !== "paused" ? `<span class="bks">set in KernelSU</span>` : ""}
      </div>` };
    }).concat(diag.map(function (l) {
      return {
        active: false, hiding: false, unknown: true, key: l,
        html: `<div class="blk unknown"><span class="dot"></span><span class="bmid">` +
              `<span class="btop"><span class="bn">${esc(l)}</span></span></span></div>`,
      };
    }));
    const active = rows.filter(function (x) { return x.active; });
    const toApply = rows.filter(function (x) { return x.pending; }).length;
    const unknown = rows.filter(function (x) { return x.unknown; });
    const paused = rows.filter(function (x) { return x.paused; });
    const waiting = rows.filter(function (x) { return !x.active && !x.unknown && !x.paused; });
    const hiding = new Set(rows.filter(function (x) { return x.hiding; })
                               .map(function (x) { return x.key; })).size;
    const htmlOf = function (a) { return a.map(function (x) { return x.html; }).join(""); };
    if (uc) uc.textContent = unknown.length ? "?" : String(hiding);
    HIDDEN_APPS = unknown.length ? -1 : hiding;
    paintHideLine();
    box.innerHTML =
      (active.length ? `<div class="blk-head">Hidden apps · ${hiding}` +
        (toApply ? ` of ${active.length} · ${toApply} to apply` : "") + `</div>` + htmlOf(active) : "") +
      (paused.length ? `<div class="blk-head">Shown until reboot · ${paused.length}</div>` + htmlOf(paused) : "") +
      (unknown.length ? `<div class="blk-head">Could not be checked · ${unknown.length}</div>` +
        `<div class="blk-sub">These are saved, but the engine did not answer, so whether they are
          in force right now is unknown.</div>` + htmlOf(unknown) : "") +
      (waiting.length ? `<div class="blk-head">Waiting · ${waiting.length}</div>` +
        `<div class="blk-sub">${waiting.some(function (x) { return x.glob; })
          ? "Nothing installed matches these yet. A pattern keeps watching, so an app installed " +
            "later is hidden the moment it appears."
          : "These apps are not installed. Each is hidden as soon as it is."}</div>` +
        htmlOf(waiting) : "");
    watchIcons(box);
  }

  document.getElementById("blocked").addEventListener("click", ev => {
    const b = ev.target.closest("button[data-act]");
    if (!b) return;
    const t = b.getAttribute("data-nmt") || "";
    if (!UID_TARGET_RE.test(t)) { toast("That entry has characters nomount won't take", "bad"); return; }
    const act = b.getAttribute("data-act");
    if (act === "save") saveOne(t, b);
    else if (act === "apply") applyNow(b);
    else if (act === "pause") pauseOne(t, b);
    else if (act === "resume") resumeOne(t, b);
    else if (act === "why") whyOne(t, b);
    else unblockOne(t, b);
  });
  // Other packages with this app's ID: a pause shows the modules' files to them too.
  async function sameAppId(pkg) {
    const r = await exec("pm list packages -U 2>/dev/null", READ);
    const id = {};
    (r.stdout || "").split("\n").forEach(function (l) {
      const m = l.match(/^package:(\S+)\s+uid:(\d+)/);
      if (m) id[m[1]] = Number(m[2]) % 100000;
    });
    if (!(pkg in id)) return null;
    return Object.keys(id).filter(function (p) { return p !== pkg && id[p] === id[pkg]; }).sort();
  }
  async function pauseOne(pkg, btn) {
    const ksu = btn.getAttribute("data-ksu") === "1";
    const same = await sameAppId(pkg);
    if (!(await confirmAction(
      "Show your modules to " + pkg + " until reboot?",
      "Use this to test whether hiding is what breaks the app. It sees everything the Suite serves " +
      "until the phone restarts or you tap Hide again.\n\n" +
      "Not for a banking app: it can remember what it saw." +
      (ksu ? "\n\nKernelSU still unmounts modules for this app." : "") +
      (!same ? "\n\nWhich other apps share its app ID could not be checked. They are shown too." :
       same.length ? "\n\nThese share its app ID and are shown too: " + same.join(", ") : ""),
      "Show until reboot"))) return;
    btn.disabled = true;
    markDirty();
    const r = await nm(`uid pause ${shq(pkg)}`);
    toast(r.errno === 0 ? "Shown until reboot" : failText(r), r.errno === 0 ? "ok" : "bad");
    refreshBlocked();
    if (r.errno === 0) offerRestart([pkg], true);
  }
  // "Why does this app still see root?", from what `nomount why` measured: one short line each,
  // with what to do. null is a thing it could not measure, which is no answer either way.
  function whyLines(w) {
    const yes = [], unknown = [];
    if (w.installed === null) return ["Not measured: the list of installed apps could not be read. Try again."];
    if (!w.installed) return ["It is not installed."];
    if (!w.engine_ok) yes.push("NoMount’s engine is not running, so nothing is hidden. Open Status.");
    else if (w.paused) yes.push("It is shown until reboot. Tap Hide again.");
    else if (w.hidden === null) unknown.push("Not measured: whether it is hidden now.");
    else if (!w.hidden) {
      yes.push(w.on_list ? "It is on your list, but not hidden now. Tap Apply now, or Reload on Status."
        : w.on_list === null ? "It is not hidden now. Tap Reload on Status."
        : "It is not on your hide list. Add it with Hide from app.");
    }
    if (w.started_before_hiding === true) yes.push("It was open before you hid it, so it can remember what it saw. Restart it.");
    else if (w.started_before_hiding === null && w.hidden && w.running !== false) {
      unknown.push("Not measured: whether it was open before you hid it. Restart it to be sure.");
    }
    const sample = (Array.isArray(w.mount_sample) ? w.mount_sample : []).slice(0, 3).join(", ");
    if (w.mounts_seen > 0) {
      yes.push("It can see " + w.mounts_seen + " module mount" + (w.mounts_seen === 1 ? "" : "s") +
               (sample ? ": " + sample : "") + ".");
      if (w.manager_umount === "on") yes.push("Umount modules is on for it. Restart the app, or use Take over in Rules.");
      else if (w.manager_umount === "off") yes.push("Turn on Umount modules for it in your root manager, then restart it.");
    } else if (w.mounts_seen === null) {
      unknown.push(w.running === false ? "Not measured: the mounts it can see. Open the app, then tap this again."
                                       : "Not measured: the mounts it can see.");
      if (w.manager_umount === "off") yes.push("Umount modules is off for it in your root manager. Turn it on, then restart it.");
    }
    if (w.manager_umount === null && w.mounts_seen !== 0) {
      unknown.push("Not measured: whether Umount modules is on for it in your root manager.");
    }
    if (w.public_files > 0) {
      yes.push(w.public_files === 1 ? "It sees 1 file that stays visible to hidden apps. See Always visible in Hiding."
        : "It sees " + w.public_files + " files that stay visible to hidden apps. See Always visible in Hiding.");
    } else if (w.public_files === null) unknown.push("Not measured: the files that stay visible to hidden apps.");
    if (!yes.length) yes.push("NoMount found nothing it can fix for this app.");
    return yes.concat(unknown, "NoMount does not hide the root manager app, Zygisk, changed properties or an " +
      "unlocked bootloader, and it does not fix Play Integrity.");
  }
  async function whyOne(pkg, btn) {
    if (!PKG_RE.test(pkg)) return;
    const done = busy(btn);
    const r = await nm("why " + shq(pkg) + " --json");
    done();
    const w = r.errno === 0 ? parseJson(r) : null;
    if (!w || w.installed === undefined) { toast(r.errno !== 0 ? failText(r) : "Failed: no answer", "bad"); return; }
    const restart = w.installed && w.running !== false &&
      (w.started_before_hiding || (w.started_before_hiding === null && w.hidden) ||
       (w.mounts_seen > 0 && w.manager_umount === "on"));
    if (!(await confirmAction("Why does " + (LABELS[pkg] || pkg) + " still find root?", whyLines(w),
      restart ? "Restart app" : "Close", restart ? "ok" : "info", "Close"))) return;
    if (restart) restartApps([pkg]);
  }
  async function resumeOne(pkg, btn) {
    const done = busy(btn, "Hiding...");
    markDirty();
    const r = await nm(`uid resume ${shq(pkg)}`);
    done();
    toast(r.errno === 0 ? "Hidden again" : failText(r), r.errno === 0 ? "ok" : "bad");
    refreshBlocked();
    if (r.errno === 0) offerRestart([pkg]);
  }
  async function applyNow(btn) {
    const done = busy(btn, "Applying...");
    markDirty();
    const before = await liveHides();
    const r = await nm("uid apply");
    done();
    const n = ((r.stdout || "").match(/\bhidden (\d+)/) || [])[1];
    const refused = /knob refused/.test(r.stdout || "");
    toast(r.errno === 0
      ? (n ? "Hidden from " + n + " app(s)" + (refused ? ", but this kernel refused the isolated-app setting" : "") : "Applied")
      : failText(r), r.errno === 0 && !refused ? "ok" : "bad");
    refreshBlocked();
    if (r.errno === 0) offerRestartNew(before);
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
  // Apps installed since the list was last looked at. Kept in this page only.
  const SEEN_KEY = "nm_apps_seen";
  let NEW_APPS = new Set();
  function readNewApps() {
    let seen = null;
    try { seen = JSON.parse(localStorage.getItem(SEEN_KEY) || "null"); } catch (e) {}
    if (!Array.isArray(seen)) { saveSeenApps(); return; }
    const known = new Set(seen);
    NEW_APPS = new Set(_pkgs.map(function (p) { return p.name; }).filter(function (p) { return !known.has(p); }));
  }
  function saveSeenApps() {
    try { localStorage.setItem(SEEN_KEY, JSON.stringify(_pkgs.map(function (p) { return p.name; }))); } catch (e) {}
  }
  function isNewApp(p) { return NEW_APPS.has(p.name) && !HIDE_IDS.has(Number(p.uid) % 100000); }
  async function loadPkgList() {
    if (_pkgsLoaded) return;
    const r = await exec("pm list packages -3 -U 2>/dev/null | sort", READ);
    _pkgs = (r.stdout || "").split("\n").map(function (l) {
      const m = l.match(/^package:(\S+)\s+uid:(\d+)/);
      return m ? { name: m[1], uid: m[2] } : null;
    }).filter(Boolean);
    if (_pkgs.length) { _pkgsLoaded = true; readNewApps(); }
    loadLabels(_pkgs.map(function (p) { return p.name; }));
    sortPkgs();
  }
  function sortPkgs() {
    _pkgs.sort(function (a, b) { return (LABELS[a.name] || a.name).localeCompare(LABELS[b.name] || b.name); });
  }
  // Apps ticked in the list, hidden together in one go.
  const PICKS = new Set();
  function paintPicks() {
    const n = PICKS.size, label = n ? "Hide " + n + " selected" : "Hide from app", hiding = $("uidHide").disabled;
    if (!hiding) $("uidHide").textContent = label;
    $("uidHide").classList.toggle("primary", n > 0);
    const b = $("pkgGo");
    if (b) { b.textContent = label; b.hidden = !n || hiding; }
  }
  async function hidePicks(btn) {
    // One run at a time: a second would leave the button disabled.
    if (btn.disabled) return;
    pkgHide();
    const saved = await hideAll([...PICKS], btn);
    saved.forEach(function (p) { PICKS.delete(p); });
    // A pattern typed meanwhile is not a filter: it stays for the next tap.
    if (!PICKS.size && $("uid").value.indexOf("*") < 0) $("uid").value = "";
    $("pkgdd").querySelectorAll(".opt").forEach(function (o) { paintPick(o, PICKS.has(o.getAttribute("data-nm"))); });
    paintPicks();
  }
  // The list is drawn a part at a time: a phone can have hundreds of apps.
  const PKG_STEP = 40;
  let _pkgRest = [], _pkgT = 0;
  function pkgRow(p) {
    const on = PICKS.has(p.name);
    return '<div class="opt' + (on ? " on" : "") + '" role="option" aria-selected="' + on + '" data-nm="' + esc(p.name) + '" data-act-down="pkgPick">' +
           '<span class="uscb">' + (on ? "✓" : "") + "</span>" +
           appIcon(p.name) + '<span class="pn">' + appName(p.name) + '</span>' +
           (HIDE_NAMES && HIDE_NAMES.has(p.name) ? '<span class="pnew">Hidden</span>'
             : isNewApp(p) ? '<span class="pnew">New</span>' : '') +
           '<span class="pu">uid ' + esc(p.uid) + '</span></div>';
  }
  function pkgMore() {
    const d = $("pkgdd");
    if (!_pkgRest.length) return;
    const t = document.createElement("div");
    t.innerHTML = _pkgRest.splice(0, PKG_STEP).map(pkgRow).join("");
    watchIcons(t);
    const foot = $("pkgGo");
    [...t.childNodes].forEach(function (n) { d.insertBefore(n, foot); });
  }
  $("pkgdd").addEventListener("scroll", function () {
    if (this.scrollTop + this.clientHeight * 2 >= this.scrollHeight) pkgMore();
  }, { passive: true });
  function pkgType() { _pkgSel = -1; clearTimeout(_pkgT); _pkgT = setTimeout(pkgFilter, 120); }
  function pkgHide() { clearTimeout(_pkgT); _pkgT = 0; _pkgRest = []; const d = $("pkgdd"); d.classList.remove("show"); d.innerHTML = ""; _pkgSel = -1; syncBack(); }
  function pkgBlur() { setTimeout(pkgHide, 130); }
  function pkgFilter() {
    const q = ($("uid").value || "").trim().toLowerCase();
    const d = $("pkgdd"); _pkgSel = -1; _pkgRest = []; clearTimeout(_pkgT); _pkgT = 0;
    if (!_pkgs.length) { pkgHide(); return; }
    const matches = q
      ? _pkgs.filter(function (p) { return p.name.toLowerCase().indexOf(q) !== -1 ||
          (LABELS[p.name] || "").toLowerCase().indexOf(q) !== -1 || p.uid.indexOf(q) !== -1; })
      : _pkgs;
    // Shown once is seen: the marks stay for this visit and are gone the next time.
    if (!q) saveSeenApps();
    if (!matches.length) { d.innerHTML = '<div class="none">No matching installed app</div>'; d.classList.add("show"); syncBack(); return; }
    const head = '<div class="pkghead">' + matches.length + ' app' + (matches.length > 1 ? 's' : '') +
                 (q ? ' match' : '') + ' · type to filter</div>';
    d.innerHTML = head + '<button type="button" class="act primary pkggo" id="pkgGo" data-act-down="pkgGo" hidden></button>';
    const first = function (p) { return PICKS.has(p.name) ? 0 : isNewApp(p) ? 1 : 2; };
    _pkgRest = [0, 1, 2].flatMap(function (k) { return matches.filter(function (p) { return first(p) === k; }); });
    pkgMore();
    paintPicks();
    d.scrollTop = 0;
    d.classList.add("show");
    syncBack();
  }
  function pkgPick(el, ev) {
    // Keeps the field focused, so the list stays open for the next tick.
    if (ev) ev.preventDefault();
    const p = el.getAttribute("data-nm"), on = !PICKS.has(p);
    if (on) PICKS.add(p); else PICKS.delete(p);
    paintPick(el, on);
    paintPicks();
  }
  function paintPick(el, on) {
    el.classList.toggle("on", on);
    el.setAttribute("aria-selected", on ? "true" : "false");
    el.querySelector(".uscb").textContent = on ? "✓" : "";
  }
  function pkgKey(e) {
    const d = $("pkgdd"); if (!d.classList.contains("show")) return;
    if (_pkgT && /^(Arrow(Down|Up)|Enter)$/.test(e.key)) pkgFilter();
    if (e.key === "ArrowDown" && _pkgSel + 1 >= d.querySelectorAll(".opt").length) pkgMore();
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
    both:      "Hiding covers every helper process.",
    appzygote: "Hiding covers the app-zygote pool only.",
    platform:  "Hiding covers the platform pool (99000-99999) only.",
    off:       "Helper processes are not hidden from.",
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
      "Helper processes your hidden apps run there see your injected files again the moment " +
      "they next look. Detectors often run as one.",
      "Stop hiding"))) return;
    const seg = $("isoSeg");
    const btns = Array.prototype.slice.call(seg.querySelectorAll(".seg-b"));
    btns.forEach(function (b) { b.disabled = true; });
    try {
      markDirty();
      const r = await nm(`uid isolated ${shq(mode)}`);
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
  // KernelSU's own DenyList rows from `uid ksu`, listed whether or not it is followed, and
  // whether its global "umount modules by default" is on. null until read.
  let KSU_ROWS = null, KSU_GLOBAL = false;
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
    KSU_ROWS = null;
    if (r.errno !== 0) {
      ksuPaint(null, "Could not read the saved setting.", true);
      paintKsuGap();
      return;
    }
    const out = r.stdout || "";
    KSU_GLOBAL = /umount modules by default"?\s+ON/.test(out);
    if (/DenyList covers\s+\d+ of \d+/.test(out)) {
      KSU_ROWS = [];
      out.split("\n").forEach(function (l) {
        const m = l.match(/^\s+(\S+)\t(?:via \S+ · )?uid (\d+) · (live|not applied|not hidden|unknown)\s*$/);
        if (m) KSU_ROWS.push({ pkg: m[1], uid: m[2], state: m[3] });
      });
    }
    paintKsuGap();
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
    const dflt = KSU_GLOBAL;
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
    if (dflt) note += " ⚠ Global umount-by-default is on: add apps under Hidden apps instead of following.";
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
      markDirty();
      let r = await nm(`uid ksu ${shq(state)}`);
      // The refusal names --force; offer it instead of leaving the user a flag to type.
      if (r.errno !== 0 && state === "on" && /--force/.test(r.stderr || "") && (await confirmAction(
        "Follow anyway?",
        ((r.stderr || "").replace(/^Error:\s*/, "").split("\n")[0]).replace(/,? or pass --force.*$/, "."),
        "Follow anyway (hides from every app)"))) {
        r = await nm("uid ksu on --force");
      }
      if (r.errno === 0) {
        toast(((r.stdout || "").replace(/^ok:/, "").trim() || "Updated") +
              (state === "on" ? ". Restart the apps that are open" : ""), "ok");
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

  // Apps the user set to "Umount modules" in KernelSU that this Suite hides from nobody: Follow
  // is off by default, so on a fresh install this is the usual "my bank still sees modules".
  // Not under KernelSU's global umount: that sets nearly every app, so the list is no choice.
  function ksuGap() {
    if (!KSU_ROWS || KSU_GLOBAL || GUARD_TRIPPED === true || ENGINE_LIVE === false) return [];
    return KSU_ROWS.filter(function (x) {
      return x.state === "not hidden" && UID_TARGET_RE.test(x.pkg) && x.pkg.indexOf("*") < 0 &&
        !(HIDE_NAMES && HIDE_NAMES.has(x.pkg));
    }).map(function (x) { return x.pkg; });
  }
  function paintKsuGap() {
    const gap = ksuGap(), n = gap.length;
    ["ksuGapS", "ksuGapH"].forEach(function (id) {
      const box = $(id);
      if (!box) return;
      box.hidden = !n;
      if (!n) { box.innerHTML = ""; return; }
      const names = id === "ksuGapH"
        ? `<div class="kgn">${gap.slice(0, 8).map(esc).join(", ")}${n > 8 ? ", …" : ""}</div>` : "";
      box.innerHTML =
        `<div class="kgt">${n === 1
          ? "KernelSU is set to “Umount modules” for 1 app, but NoMount isn’t hiding from it."
          : "KernelSU is set to “Umount modules” for " + n + " apps, but NoMount isn’t hiding from them."}</div>` +
        names +
        `<div class="btns u-wrap"><button class="act primary u-btn-tight" data-act="ksuAddGap">` +
        (n === 1 ? "Add this app" : "Add these " + n + " apps") + `</button>` +
        `<button class="act u-btn-tight" data-act="setKsuSource" data-arg="on">Follow KernelSU</button>` +
        `</div>`;
    });
  }
  // One command for all of them. `export`, not a VAR=val prefix: a prefix applies only to the
  // first command of a ";"-separated list, so the others would run without NM_BIN.
  async function blockAll(pkgs) {
    const b = await bin();
    return exec(`export NM_BIN=${shq(b.replace(/nomount$/, "nm"))}; ` +
      pkgs.map(function (p) { return `${shq(b)} uid block ${shq(p)}`; }).join("; "));
  }
  // Hides them in one run, so there is one restart question at the end. Returns the ones saved.
  async function hideAll(pkgs, btn) {
    const list = pkgs.filter(function (p) { return PKG_RE.test(p); });
    if (!list.length) return [];
    const done = busy(btn, "Hiding...");
    markDirty();
    const r = await blockAll(list);
    const mine = function (p) { return list.indexOf(p) >= 0; };
    const hid = justHidden(r.stdout).filter(mine), saved = justHidden(r.stdout, true).filter(mine);
    // Removed since the list was read: on the hide list, with nothing to hide from yet.
    const later = [...(r.stdout || "").matchAll(/^ok: (\S+) saved - not installed now\b/gm)].map(function (m) { return m[1]; }).filter(mine);
    done();
    await Promise.all([refreshBlocked(), refreshKsuSource()]);
    const failed = list.length - saved.length - later.length, why = failed ? (r.stderr || "").trim() : "";
    const said = failed ? saved.length + " hidden, " + failed + " failed"
      : saved.length || !later.length ? saved.length + " app(s) hidden" : "";
    toast([said, later.length ? later.length + " saved for when installed" : ""].filter(Boolean).join(" · ") +
          (why ? "\n" + why : ""), failed ? "bad" : "ok");
    offerRestart(hid);
    return saved.concat(later);
  }
  async function ksuAddGap(btn) {
    const gap = ksuGap();
    if (!gap.length) { paintKsuGap(); return; }
    if (!(await confirmAction(
      gap.length === 1 ? "Hide from " + gap[0] + "?" : "Hide from these " + gap.length + " apps?",
      "Each one is added to your hide list, the same as Hide from app. They see the stock ROM, so " +
      "your module changes don't apply inside them." +
      (gap.length > 1 ? "\n\n" + gap.join("\n") : ""),
      gap.length === 1 ? "Hide" : "Hide all " + gap.length, "ok"))) return;
    hideAll(gap, btn);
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
    const r = await exec("sh /data/adb/modules/meta-nomount/uidscan.sh", READ);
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
    const found = US.size;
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
      US.size ? `${US.size} candidate(s)${note}`
        : found ? `No new candidates${note}`
        : `No known detector found. Banking apps often do not show up here: add yours by name${note}`,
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
    loadLabels([...US.keys()]);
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
        aria-label="${esc((LABELS[pkg] ? LABELS[pkg] + " " : "") + pkg)}">
        <span class="uscb">${e.pick ? "✓" : ""}</span>
        ${appIcon(pkg)}
        <span class="usn">${appName(pkg)}</span>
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
    watchIcons(box);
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
    markDirty();
    const r = await blockAll(picks);
    const listed = await liveHides();
    // Correctness here rests entirely on reading the list back. If THAT failed, every
    // pick counts as failed and the toast says "0 hidden, N failed" -- when the blocks
    // may all have landed. Say what is actually known instead.
    if (!listed) {
      done();
      refreshBlocked();
      toast("Applied, but the hide list could not be read back, so this cannot confirm which", "bad");
      return;
    }
    let ok = 0, bad = 0;
    picks.forEach(function (p) {
      if (listed.has(p)) { ok++; US.delete(p); } else bad++;
    });
    done();
    usRender();
    refreshBlocked();
    const tail = skipped ? `, ${skipped} rejected by the name check` : "";
    // Not 0 means the run was cut off mid-list, so the counts are of a half-finished pass.
    if (r.errno !== 0) toast(`The hide run did not finish: ${ok} hidden, ${bad} not${tail}`, "bad");
    else toast(bad || skipped ? `${ok} hidden, ${bad} failed${tail}` : `${ok} app(s) hidden`,
          bad || skipped ? "bad" : "ok");
    refreshKsuSource();
    offerRestart(justHidden(r.stdout).filter(function (p) { return picks.indexOf(p) >= 0; }));
  }
  async function addGlobs(btn) {
    const done = busy(btn, "Adding...");
    markDirty();
    const before = await liveHides();
    const r = await nm("uid preset detectors --globs");
    if (r.errno === 0) toast((r.stdout || "").replace(/^preset /, "").trim() || "Added", "ok");
    else toast("Failed: " + (r.stderr || "error"), "bad");
    done();
    refreshBlocked();
    if (r.errno === 0) offerRestartNew(before);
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
    markDirty();
    const r = await nm(`uid unblock ${shq(target)}`);
    if (r.errno === 0) unhidden(target, r);
    else toast(failText(r), "bad");
    refreshBlocked();
    refreshKsuSource();
  }
  async function saveOne(target, btn) {
    btn.disabled = true;
    markDirty();
    const r = await nm(`uid block ${shq(target)}`);
    if (r.errno === 0) toast((r.stdout || "").replace(/^ok:\s*/, "").trim() || `${target} saved`, "ok");
    else toast(failText(r), "bad");
    refreshBlocked();
  }

  function setExp(h) {
    if (h) h.setAttribute("aria-expanded", h.classList.contains("open") ? "true" : "false");
  }
