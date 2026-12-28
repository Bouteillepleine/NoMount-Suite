  "use strict";

  async function refreshModules() {
    const box = $("modules");
    // This pane's exec environment has no PATH -- the same gap that made a bare `stat`
    // exit 127 and report the canary as unmeasurable. `basename` is gone entirely here
    // (parameter expansion needs no binary) and awk is reached through an exported PATH.
    // The loop also ends with a sentinel: r.errno is the LAST echo's status and is 0
    // however the body fared, so a shell missing those commands produced a full-looking
    // card and drove the served count to 0 -- which is painted as "fully covered".
    const r = (await exec(
      'export PATH=/system/bin:/system/xbin:/vendor/bin; ' +
      'for d in /data/adb/modules/*/; do [ -d "$d" ] || continue; ' +
      'id=${d%/}; id=${id##*/}; ' +
      'mnt=$(NM_P="/adb/modules/$id" awk \'$4==ENVIRON["NM_P"] || index($4, ENVIRON["NM_P"] "/")==1 {n++} END{print n+0}\' /proc/self/mountinfo 2>/dev/null); ' +
      'nm=$(sed -n \'s/^name=//p\' "$d/module.prop" 2>/dev/null | head -n 1 | tr -d \'\\r|\'); ' +
      '[ "$id" = meta-nomount ] && { echo "$id|suite|$mnt|$nm"; continue; }; ' +
      '[ "$id" = kernelnosu ] && { echo "$id|su|$mnt|$nm"; continue; }; ' +
      'st=on; [ -f "$d/skip_mount" ] && st=nomnt; { [ -f "$d/disable" ] || [ -f "$d/remove" ]; } && st=off; ' +
      'echo "$id|$st|$mnt|$nm"; done; echo "done=1"', READ
    ));
    const probed = /(^|\n)done=1$/.test((r.stdout || "").trim());
    if (r.errno !== 0 || !probed) {
      box.innerHTML = '<div class="empty">Unknown: the module list could not be read.</div>';
      $("modcount").textContent = "?"; $("mMod").textContent = "?";
      // Nothing was measured, so the served count must not be painted as a claim: -1 is
      // what paintModuleMetric already treats as "say nothing".
      MOD_SERVED = -1;
      return;
    }
    const out = r.stdout.trim().split("\n").filter(function (l) { return l !== "done=1"; })
      .join("\n");
    if (!out) { box.innerHTML = '<div class="empty">No modules installed.</div>'; $("modcount").textContent = "0"; $("mMod").textContent = "0"; return; }
    const byModule = await planByModule();
    // Ids on the module skip list: "yours" can be taken off it, "built in" cannot.
    // leftBy: its own mounts are left alone. ownBy: they are taken over.
    const skipBy = Object.create(null), leftBy = Object.create(null), ownBy = Object.create(null);
    TAKEOVER = null;
    ((await nm("module list")).stdout || "").split("\n").forEach(function (l) {
      const t = /^take over other modules' mounts: (on|off)$/.exec(l);
      if (t) TAKEOVER = t[1] === "on";
      const m = /^([A-Za-z0-9._-]+)\t(yours|built in)\b/.exec(l);
      if (m) skipBy[m[1]] = m[2];
      const o = /^([A-Za-z0-9._-]+)\t(own mounts taken over|mounts left alone(?: by a path)?|mounts always left alone)\b/.exec(l);
      if (o) (o[2] === "own mounts taken over" ? ownBy : leftBy)[o[1]] = o[2];
    });
    paintTakeover();
    // Served means the engine holds a live rule from the module, not that the plan lists
    // files: with the engine down or the Suite parked the plan still has them.
    const dump = await ruleDump();
    const liveBy = {};
    if (dump.ok) dump.lines.forEach(function (l) {
      const m = _ruleModule(l); liveBy[m] = (liveBy[m] || 0) + 1;
    });
    const isLive = function (id) { return dump.ok && (liveBy[id] || 0) > 0; };
    // The check already works out which modules ship files nobody serves
    // and names the owner. Say it on the row, not only in the count.
    const unservedBy = Object.create(null);
    (otherBoot(CHECK) ? [] : allRows(CHECK)).forEach(function (c) {
      if (c.name === "module content not served" && c.owner) unservedBy[c.owner] = c;
    });
    const rows = out.split("\n").filter(Boolean);
    $("modcount").textContent = rows.length;
    let served = 0, planned = 0;
    box.innerHTML = rows.map((l) => {
      const p = l.split("|");
      const id = p[0];
      // module.prop's name= is what the manager shows; the folder id is the subtitle.
      const title = (p[3] || "").trim();
      const plan = byModule ? (byModule.modules[id] || { files: 0, overlay: false, vfs: false }) : null;
      const cnt = plan ? plan.files : 0;
      const mntRaw = (p[2] || "").trim();
      const mnt = /^\d+$/.test(mntRaw) ? parseInt(mntRaw, 10) : -1;
      let label, cls, showCnt = false, tip = "";
      if (p[1] === "suite") { label = "suite"; cls = "suite"; tip = "The NoMount Suite metamodule itself."; }
      else if (p[1] === "su") { label = "su backend"; cls = "su"; served++; planned++; tip = "Provides su; not injected by the Suite."; }
      else if (p[1] === "off" || (p[1] === "nomnt" && !leftBy[id] && !ownBy[id])) { label = "skipped"; cls = "off"; tip = "Has a disable / remove / skip_mount marker, so the Suite leaves it alone."; }
      else if (skipBy[id]) {
        label = skipBy[id] === "yours" ? "skipped by you" : "skipped"; cls = "off";
        tip = skipBy[id] === "yours" ? (ownBy[id] ? "The files it mounts itself are served until the next reboot."
                                                 : "On your module skip list, so the Suite serves none of its files.")
                                     : "The Suite never serves this module.";
      }
      else if (!plan) { label = "?"; cls = "off"; tip = "The plan could not be read, so what this module contributes is unknown."; }
      else if ((plan.overlay || plan.vfs) && !isLive(id)) {
        label = "not live"; cls = "info"; showCnt = true; planned++;
        tip = !dump.ok ? "The engine's rule list could not be read, so whether it is served is unknown."
          : plan.my > 0 && plan.my === plan.want
            ? "Planned, but the engine holds no rule from it. Its files are on my_* partitions, which change only at boot: reboot."
          : plan.my > 0
            ? "Planned, but the engine holds no rule from it. Press Reload on Status; its my_* files wait for the next boot."
            : "Planned, but the engine holds no rule from it. Press Reload on Status.";
      }
      else if (plan.overlay && plan.vfs) { label = "vfs + overlay"; cls = "ov"; served++; planned++; showCnt = true; }
      else if (plan.overlay) { label = "overlay"; cls = "ov"; served++; planned++; showCnt = true; }
      else if (plan.vfs) { label = "vfs"; cls = "vfs"; served++; planned++; showCnt = true; }
      else if (plan.bind) { label = "bind"; cls = "off"; served++; planned++; showCnt = true;
                            tip = "Served by a real bind mount, not an injection: a my_* target is bound unless the my_hookless trial is on."; }
      else if (leftBy[id] && leftBy[id] !== "mounts always left alone") {
        label = "left alone"; cls = "off";
        tip = ownBy[id] ? "From the next reboot this module mounts its files itself, and apps can see that."
                        : "This module mounts its files itself, and apps can see that.";
      }
      else if (ownBy[id] && !isLive(id)) {
        label = "not live"; cls = "info"; planned++;
        tip = !dump.ok ? "The engine's rule list could not be read, so whether it is served is unknown."
          : "NoMount took over its mounts, but the engine holds no rule from it. Reboot to serve them again.";
      }
      else if (ownBy[id]) { label = "mounts taken over"; cls = "vfs"; served++; planned++; tip = "This module mounts files itself. NoMount serves them instead, without a mount."; }
      else { label = "nothing to inject"; cls = "off"; tip = "This module ships no files the Suite can serve: scripts, zygisk, binaries, or an empty partition directory."; }
      // A new choice takes its taken-over files away only at the reboot.
      if (ownBy[id] && isLive(id) && (label === "left alone" || label === "skipped by you")) { served++; planned++; }
      // A module that contributes nothing says so in the left slot, where a file
      // count would be. As a chip it sat where `mountless` sits on every other
      // row, and the column stopped being a column.
      const quiet = label === "skipped" || label === "skipped by you" || label === "left alone" || label === "nothing to inject";
      const files = (showCnt && cnt > 0)
        ? `<span class="files">${cnt} file${cnt > 1 ? "s" : ""}</span>`
        : quiet
        ? `<span class="files status"${tipAttrs(tip)}>${label}</span>`
        : `<span class="files"></span>`;
      // Mountless is the normal state and is on nearly every row, so it is the
      // quiet one: owning a mount is the exception and keeps the colour. It is
      // also LAST, because the chips are right-aligned and only a chip of the
      // same width on every row lines them up.
      const vis = mnt < 0
        ? `<span class="tag off"${tipAttrs("The mount table could not be read, so this module's visibility is unknown. Not a claim that it owns no mount")}>mounts unknown</span>`
        : mnt > 0
        ? `<span class="tag info"${tipAttrs(`This module has ${mnt} mount(s) of its own in the mount table, visible to a scanner`)}>${mnt} mount${mnt > 1 ? "s" : ""}</span>`
        : `<span class="tag quiet"${tipAttrs("Nothing this module owns appears in the mount table")}>mountless</span>`;
      const uns = unservedBy[id];
      if (uns) {
        label = "not served"; cls = "info"; tip = "";
      }
      const why = uns
        ? `<div class="mwhy">${esc(redactUids(uns.evidence || uns.meaning || ""))}</div>`
        : "";
      const kind = quiet
        ? ""
        : `<span class="tag ${cls}"${tipAttrs(tip)}>${label}</span>`;
      const head = title && title !== id
        ? `<div class="mname">${esc(title)}</div><div class="mid">${esc(id)}</div>`
        : `<div class="mname">${esc(id)}</div>`;
      return `<div class="mrow${uns ? " unserved" : ""}">${head}${why}` +
             `<div class="mmeta">${files}${kind}${vis}` +
             `</div>` +
             moduleChoice(id, p[1], skipBy[id], leftBy[id], mnt > 0 || !!ownBy[id]) +
             `</div>`;
    }).join("");
    MOD_SERVED = dump.ok && byModule ? served : -1;
    MOD_PLANNED = planned;
    paintModuleMetric();
  }

  // Serve, leave its own mounts alone, or don't serve, worked out from both lists.
  function moduleChoice(id, st, skip, left, own) {
    if (!/^[A-Za-z0-9._-]+$/.test(id) || (st !== "on" && st !== "nomnt") || skip === "built in") return "";
    const always = left === "mounts always left alone", byPath = left === "mounts left alone by a path";
    const listed = left === "mounts left alone";
    const cur = skip ? "skip" : listed ? "leave" : "serve";
    const opts = [["serve", "Serve"]];
    if (!always) opts.push(["leave", "Leave its mounts alone"]);
    opts.push(["skip", "Don't serve"]);
    const notes = [];
    if (always) notes.push("Its own mounts are always left alone: taking them over breaks its hooks.");
    else if (byPath) notes.push("A path in absorb-skip.txt already leaves its mounts alone. Only editing that file changes it.");
    else if (!own) notes.push("It has no mounts of its own now.");
    else if (cur === "skip" && !listed) {
      notes.push("Its own mounts are still taken over. Tap Don't serve again to leave them alone.");
    }
    if (TAKEOVER === false && !always) {
      notes.push("Taking over mounts is off for all modules, so its mounts are left alone whatever you pick.");
    }
    return `<details class="ndet"><summary>Change</summary><div class="seg u-mt9" role="radiogroup" aria-label="What NoMount does with this module">` +
      opts.map((o) => `<button type="button" class="seg-b${o[0] === cur ? " on" : ""}" role="radio" ` +
        `aria-checked="${o[0] === cur}" data-act="setModule" data-arg="${o[0]}" data-cur="${cur}" ` +
        `data-left="${listed ? 1 : 0}" data-own="${own && !always && !byPath ? 1 : 0}" data-nmm="${esc(id)}">${o[1]}</button>`).join("") +
      `</div>` + notes.map((n) => `<p class="note">${n}</p>`).join("") + `</details>`;
  }

  function paintTakeover() {
    const seg = $("takeSeg");
    seg.classList.toggle("unknown", TAKEOVER === null);
    seg.querySelectorAll(".seg-b").forEach(function (b) {
      const on = TAKEOVER !== null && (b.dataset.v === "on") === TAKEOVER;
      b.classList.toggle("on", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
    $("takeState").textContent = TAKEOVER === null ? "Could not read the saved setting."
      : TAKEOVER ? "Done at every boot. Change a single module under Modules."
      : "Every module's own mounts are left alone. Apps and detectors can see them.";
  }
  async function setTakeover(btn, to) {
    if ((to !== "on" && to !== "off") || (TAKEOVER !== null && (to === "on") === TAKEOVER)) return;
    if (to === "off" && !(await confirmAction("Stop taking over mounts?",
      "After a reboot, modules that mount their own files do it themselves again. Apps and " +
      "detectors can see those mounts. The choice you made for each module is kept.",
      "Turn off"))) return;
    const done = busy(btn);
    markDirty();
    const r = await nm("module takeover " + shq(to));
    done();
    toast(r.errno === 0 ? "Saved · reboot to finish" : failText(r), r.errno === 0 ? "ok" : "bad");
    if (r.errno === 0) noteReboot("module");
    await refreshModules();
    if (r.errno === 0) rebootDevice(null, "Your choice is saved.");
  }

  async function setModule(btn, to) {
    const id = btn.getAttribute("data-nmm") || "", cur = btn.getAttribute("data-cur");
    const left = btn.getAttribute("data-left") === "1", own = btn.getAttribute("data-own") === "1";
    if (!/^[A-Za-z0-9._-]+$/.test(id) || (to === cur && (to !== "skip" || left))) return;
    if (to === "leave" && !(await confirmAction("Leave its mounts alone?",
      own ? "The module mounts its files itself again, as it does without NoMount. Apps and " +
            "detectors can see those mounts. This needs a reboot."
          : "It has no mounts of its own now. If it makes some later, they stay, and apps and " +
            "detectors can see them.", "Leave alone"))) return;
    if (to === "skip" && !(await confirmAction("Stop serving this module?",
      own ? "NoMount serves none of its files. The module stays on and its scripts still run, " +
            "so it mounts its own files again after a reboot, and detectors can see those mounts."
          : "NoMount serves none of its files. The module stays on and its scripts still run. " +
            "If it mounts files later, they stay, and detectors can see them.",
      "Don't serve"))) return;
    const done = busy(btn);
    markDirty();
    // `skip` last: until it is saved the page still offers Don't serve, so a failure can be
    // tried again.
    // Mounts already taken over stay served until a reboot, also when an earlier tap saved `leave`.
    let r = { errno: 0 }, reboot = own && to !== "serve";
    if (cur === "skip" && to !== "skip") r = await nm("module unskip " + shq(id));
    if (r.errno === 0 && !left && to !== "serve") {
      r = await nm("module leave " + shq(id));
    } else if (r.errno === 0 && left && to === "serve") {
      r = await nm("module unleave " + shq(id)); reboot = own;
    }
    if (r.errno === 0 && to === "skip") r = await nm("module skip " + shq(id));
    let ok = r.errno === 0, msg = ok ? "Saved · reboot to finish" : failText(r);
    // Not before a reboot that is needed anyway: a Reload would drop its files until then.
    if (ok && !reboot) {
      const rl = await nm("reload");
      ok = rl.errno === 0;
      msg = ok ? "Saved. Files on my_* partitions change at the next reboot"
               : "Saved, but Reload failed. " + failText(rl, (rl.stderr || "").trim());
    }
    if (ok && reboot) noteReboot("module");
    // Back to Serve takes it off a list, so that one gets an Undo, and no popup over it.
    const undo = r.errno === 0 && to === "serve";
    if (undo) {
      toastUndo(!ok ? msg : "Removed " + id + " from the list" + (reboot ? " · reboot to finish" : ""), ok ? "ok" : "bad",
        function () { moduleBack(id, cur === "skip", left, own); });
    } else toast(msg, ok ? "ok" : "bad");
    RULES = null;
    PLAN_BY_MODULE = null;
    done();
    await refreshAll();
    if (ok && reboot && !undo) rebootDevice(null, "Your choice is saved.");
  }
  // Undo of Serve: back on the lists it was on.
  async function moduleBack(id, skip, left, own) {
    markDirty();
    let r = skip ? await nm("module skip " + shq(id)) : { errno: 0 };
    if (r.errno === 0 && left) r = await nm("module leave " + shq(id));
    if (r.errno === 0 && skip && !own) r = await nm("reload");
    if (r.errno === 0 && own) noteReboot("module");
    toast(r.errno !== 0 ? "Could not undo. " + failText(r)
          : own ? "Put back · reboot to finish" : "Put back", r.errno === 0 ? "ok" : "bad");
    RULES = null;
    PLAN_BY_MODULE = null;
    await refreshAll();
  }

  async function refreshRuleSummary() {
    const d = await ruleDump();
    if (!d.ok) {
      $("rulechip").textContent = "?";
      $("rulebreak").textContent = "Unknown \u2014 the engine did not answer.";
      return;
    }
    const rro = d.rro.length, vfs = d.injects.length - rro;
    $("rulechip").textContent = d.injects.length;
    $("rulebreak").textContent = d.injects.length
      ? `${vfs} file redirect${vfs === 1 ? "" : "s"} · ${rro} RRO overlay APK${rro === 1 ? "" : "s"}, all Prism, no mounts`
      : "No rules active.";
    _paintRuleModuleBar(d.lines.filter((l) => !l.includes("(virtual dir)")));
  }

  const _RM_PALETTE = ["#57e6c3", "#7c9cff", "#c792ea", "#4fd1e0", "#9ccc65", "#a5b4fc", "#5eead4"];
  function _paintRuleModuleBar(lines) {
    const box = $("ruleModuleBar"); if (!box) return;
    if (!lines.length) { box.classList.add("u-hide"); box.innerHTML = ""; return; }
    const counts = {};
    lines.forEach((l) => { const m = _ruleModule(l); counts[m] = (counts[m] || 0) + 1; });
    const entries = Object.keys(counts).map((k) => [k, counts[k]]).sort((a, b) => b[1] - a[1]);
    const total = lines.length;
    const MAX = 5;
    const shown = entries.slice(0, MAX);
    const rest = entries.slice(MAX);
    if (rest.length) shown.push(["other", rest.reduce((a, e) => a + e[1], 0), true]);
    const col = (e, i) => e[2] ? "var(--faint)" : _RM_PALETTE[i % _RM_PALETTE.length];
    const seg = shown.map((e) =>
      `<span title="${esc(e[0])}: ${e[1]}"></span>`
    ).join("");
    const legend = shown.map((e) => {
      const nm = e[2] ? `other (${rest.length} module${rest.length > 1 ? "s" : ""})` : e[0];
      return `<span class="rmleg"><span class="rmsw"></span>` +
             `<span class="rmname${e[2] || e[0] === "(other)" ? " rmother" : ""}" title="${esc(nm)}">${esc(nm)}</span> <b>${e[1]}</b></span>`;
    }).join("");
    box.classList.remove("u-hide");
    box.innerHTML = `<div class="rmbar">${seg}</div><div class="rmlegend">${legend}</div>`;
    const bars = box.querySelectorAll(".rmbar > span");
    const swatches = box.querySelectorAll(".rmsw");
    shown.forEach((e, i) => {
      if (bars[i]) {
        bars[i].style.width = `${(e[1] / total * 100).toFixed(2)}%`;
        bars[i].style.background = col(e, i);
      }
      if (swatches[i]) swatches[i].style.background = col(e, i);
    });
  }

  var _files = [];
  async function refreshFiles() {
    const box = $("vfsdirs");
    const d = await ruleDump();
    if (!d.ok) {
      $("vfscount").textContent = "?";
      box.innerHTML = '<div class="empty">Unknown \u2014 the engine did not answer.</div>';
      _files = [];
      return;
    }
    const isOv = (p) => /\/overlay\/[^\s]*\.apk$/.test(p);
    const dirs = {};
    _files = d.injects.filter(Boolean).sort();
    for (const vp of _files) {
      const dir = vp.replace(/\/[^/]*$/, "") || "/";
      const e = dirs[dir] || (dirs[dir] = { n: 0, ov: 0 });
      e.n++; if (isOv(vp)) e.ov++;
    }
    const keys = Object.keys(dirs).sort((a, b) => dirs[b].n - dirs[a].n || a.localeCompare(b));
    $("vfscount").textContent = _files.length;
    if (!keys.length) box.innerHTML = '<div class="empty">No rules active.</div>';
    else box.innerHTML = keys.map((k) => {
      const e = dirs[k], ov = e.ov === e.n;
      return `<div class="row"><span class="name mono pathwrap">${esc(k)}</span>` +
        `<span class="sub u-hint">${e.n} ` +
        `${ov ? "apk" : "file"}${e.n > 1 ? "s" : ""}</span>` +
        `<span class="tag ${ov ? "ov" : "vfs"}">${ov ? "RRO" : "Prism"}</span></div>`;
    }).join("");
    if (!$("vfsfull").classList.contains("u-hide")) renderFilesFull();
  }
  const WO_PATH_RE = /^\/[^\x00-\x1f\x7f]+$/;
  function toggleWhiteouts(h) {
    const on = h.classList.toggle("open");
    setExp(h);
    $("wobody").classList.toggle("u-hide", !(on));
    if (on) refreshWhiteouts();
  }
  // Paths the user hid that Clear rules would expose until Reload; -1 when unread.
  let WO_EXPOSED = -1;
  async function whiteoutSets() {
    const r = await nm("whiteout list");
    if (r.errno !== 0) { WO_EXPOSED = -1; return { ok: false, durable: [], auto: [] }; }
    const durable = (r.stdout || "").split("\n").map(x => x.trim())
      .filter(Boolean).filter(l => !/^no whiteouts/.test(l));
    WO_EXPOSED = durable.filter(function (l) {
      return /^hidden/.test((l.split("\t")[1] || "").trim()) && !MY_PART_RE.test(l.split("\t")[0]);
    }).length;
    const live = await ruleDump();
    const auto = live.ok
      ? live.lines.filter(l => l.includes("(whiteout)"))
          .map(l => (l.split(" (whiteout)")[0] || "").trim())
          .filter(p => p && !durable.some(x => x.split("	")[0] === p))
      : [];
    return { ok: true, durable, auto };
  }

  async function woChipOnly() {
    const w = await whiteoutSets();
    $("wochip").textContent = w.ok ? String(w.durable.length + w.auto.length) : "?";
  }
  async function refreshWhiteouts() {
    const box = $("woList");
    const w = await whiteoutSets();
    if (!w.ok) {
      $("wochip").textContent = "?";
      box.innerHTML = '<div class="empty">Unknown: the list could not be read.</div>';
      return;
    }
    const lines = w.durable;
    const auto = w.auto;
    const autoHtml = auto.map((p) =>
      `<div class="row abrow"><span class="ab-main">` +
      `<div class="ab-path">${esc(p)}</div>` +
      `<div class="ab-why">managed automatically; it goes when the module that asked for it goes</div>` +
      `</span><span class="tag vfs">from a module</span></div>`).join("");

    if (!lines.length) {
      $("wochip").textContent = String(auto.length);
      box.innerHTML = auto.length
        ? '<div class="empty">Nothing saved by you. The Suite hid ' + auto.length +
          ' ROM path' + (auto.length > 1 ? 's' : '') +
          " in place of a module's tmpfs:</div>" + autoHtml
        : '<div class="empty">Nothing hidden.</div>';
      return;
    }
    $("wochip").textContent = String(lines.length + auto.length);
    box.innerHTML = lines.map(l => {
      const path = l.split("\t")[0];
      const st = (l.split("\t")[1] || "").trim();
      const cls = /^hidden/.test(st) ? "vfs"
        : /^not applied \(and no such path/.test(st) ? "off" : "info";
      // Reload leaves my_* paths alone, so the button would do nothing for one.
      const reload = !MY_PART_RE.test(path) &&
        (/^not applied - run/.test(st) || /^applied, but still visible/.test(st));
      const hint = /^not applied - run/.test(st) ? "saved, not live yet"
                 : /^not applied - my_\*/.test(st) ? "saved · my_* paths change only at boot, so reboot to hide it"
                 : /^refused - /.test(st) ? "safety check: " + st.slice(10)
                 : /^applied, but still visible/.test(st)
                   ? (MY_PART_RE.test(path) ? "the engine is not serving it · reboot" : "the engine is not serving it")
                 : /^not applied \(and no such path/.test(st) ? "this ROM has no such path · nothing to hide"
                 : "";
      const tag = /^not applied \(/.test(st) ? "not applied" : st.split(" - ")[0];
      return `<div class="row abrow"><span class="ab-main">` +
             `<div class="ab-path">${esc(path)}</div>` +
             (hint ? `<div class="ab-why">${esc(hint)}</div>` : "") + `</span>` +
             `<span class="tag ${cls}">${esc(tag)}</span>` +
             (reload ? `<button class="act u-btn-tight" data-act="reloadRules">Reload</button>` : "") +
             `<button class="bx" title="Stop hiding" aria-label="Stop hiding" data-act="wodel" data-nmp="${esc(path)}">✕</button></div>`;
    }).join("") + autoHtml;
  }
  async function woAdd(btn) {
    const v = ($("woPath").value || "").trim();
    if (!v) { toast("Enter an absolute path", "bad"); return; }
    if (!WO_PATH_RE.test(v)) { toast("An absolute path, on one line", "bad"); return; }
    const done = busy(btn, "Hiding...");
    const r = await woApply(v);
    if (r.errno === 0) $("woPath").value = "";
    RULES = null;
    PLAN_BY_MODULE = null;
    done(); refreshWhiteouts(); refreshStatus();
  }
  // The result line, then any notes; a my_* add or remove says it waits for the next boot.
  function woSaid(r) {
    const out = (r.stdout || "").trim().split("\n").pop().replace(/^ok:\s*/, "");
    return [out].concat((r.stderr || "").trim().split("\n")).filter(Boolean).join("\n");
  }
  async function woApply(path) {
    markDirty();
    const r = await nm(`whiteout add ${shq(path)}`);
    const txt = ((r.stdout || "") + (r.stderr || "")).trim();
    toast(r.errno === 0 ? (woSaid(r) || "Hidden") : failText(r, txt),
          r.errno === 0 ? "ok" : "bad");
    return r;
  }
  async function woRemove(path, btn) {
    if (!(await confirmAction(
      "Stop hiding " + path + "?",
      MY_PART_RE.test(path)
        ? "my_* paths change only at boot, so it stays hidden until the next boot and is visible " +
          "to every app after that, unless a module still hides it. The entry is removed from your list."
        : "That path becomes visible again to every app the moment it next looks, and the entry " +
          "is removed from your list. A module that hid it will hide it again on the next boot; " +
          "one you added by hand will not come back.",
      "Stop hiding"))) return;
    const done = busy(btn);
    markDirty();
    const r = await nm(`whiteout remove ${shq(path)}`);
    const txt = ((r.stdout || "") + (r.stderr || "")).trim();
    const said = woSaid(r);
    if (r.errno !== 0) toast("Failed: " + (txt || "error"), "bad");
    else toastUndo(!said || / no longer hidden$/.test(said) ? "Removed " + path : said, "ok", async function () {
      await woApply(path);
      RULES = null;
      PLAN_BY_MODULE = null;
      refreshWhiteouts(); refreshStatus();
    });
    RULES = null;
    PLAN_BY_MODULE = null;
    done(); refreshWhiteouts(); refreshStatus();
  }
  function togglePublic(h) {
    const on = h.classList.toggle("open");
    setExp(h);
    $("pubbody").classList.toggle("u-hide", !on);
    if (on) refreshPublic();
  }
  async function publicRows() {
    const r = await nm("public list");
    if (r.errno !== 0) return null;
    return (r.stdout || "").split("\n").filter(function (l) { return l.indexOf("\t") > 0; })
      .map(function (l) { return { path: l.split("\t")[0], state: l.split("\t")[1] || "" }; });
  }
  async function pubChipOnly() {
    const rows = await publicRows();
    $("pubchip").textContent = rows ? String(rows.length) : "?";
  }
  async function refreshPublic() {
    const box = $("pubList");
    const rows = await publicRows();
    $("pubchip").textContent = rows ? String(rows.length) : "?";
    if (!rows) { box.innerHTML = '<div class="empty">Unknown: the list could not be read.</div>'; return; }
    if (!rows.length) { box.innerHTML = '<div class="empty">Nothing kept visible.</div>'; return; }
    box.innerHTML = rows.map(function (e) {
      const pending = /^not applied/.test(e.state), atBoot = /reboot$/.test(e.state);
      const stuck = /^stays hidden/.test(e.state);
      const tag = stuck ? "stays hidden" : pending ? "not applied" : e.state === "applied" ? "applied" : "saved";
      return `<div class="row abrow"><span class="ab-main">` +
             `<div class="ab-path">${esc(e.path)}</div>` +
             (stuck ? `<div class="ab-why">it replaces a stock file, so hidden apps get the stock one</div>`
               : atBoot ? `<div class="ab-why">applies at the next boot</div>`
               : pending ? `<div class="ab-why">saved, not live yet</div>` : "") + `</span>` +
             `<span class="tag ${pending || stuck ? "info" : "vfs"}">${esc(tag)}</span>` +
             (pending && !atBoot ? `<button class="act u-btn-tight" data-act="reloadRules">Reload</button>` : "") +
             `<button class="bx" title="Stop keeping it visible" aria-label="Stop keeping it visible" ` +
             `data-act="pubDel" data-nmp="${esc(e.path)}">✕</button></div>`;
    }).join("");
  }
  // public.txt changes reach the engine only through a pass, so each edit reloads.
  async function pubEdit(verb, path, btn) {
    const done = busy(btn);
    markDirty();
    const r = verb === "add" ? await nm("public add " + shq(path)) : await nm("public remove " + shq(path));
    let ok = r.errno === 0, msg = "";
    if (!ok) msg = failText(r, ((r.stdout || "") + (r.stderr || "")).trim());
    else {
      const rl = await nm("reload");
      ok = rl.errno === 0;
      const row = ok && verb === "add" ? (await publicRows() || []).find(function (e) { return e.path === path; }) : null;
      msg = ok && row && /^stays hidden/.test(row.state) ? "Saved, but it stays hidden: it replaces a stock file"
               : ok && row && /^not applied/.test(row.state) ? "Saved. It applies at the next boot"
               : ok ? (verb === "add" ? "Kept visible" : "Removed " + path) +
                 ". Apps already running keep their view until they restart."
               : "Saved, but Reload failed. " + failText(rl, (rl.stderr || "").trim());
    }
    if (r.errno === 0 && verb === "remove") {
      toastUndo(msg, ok ? "ok" : "bad", function () { pubEdit("add", path, null); });
    } else toast(msg, ok ? "ok" : "bad");
    RULES = null;
    PLAN_BY_MODULE = null;
    done(); refreshPublic(); refreshStatus();
    return r;
  }
  async function pubAdd(btn) {
    const v = ($("pubPath").value || "").trim();
    if (!WO_PATH_RE.test(v)) { toast("An absolute path, on one line", "bad"); return; }
    const r = await pubEdit("add", v, btn);
    if (r.errno === 0) $("pubPath").value = "";
  }
  async function pubDel(btn) {
    const p = btn.getAttribute("data-nmp") || "";
    if (!WO_PATH_RE.test(p)) { toast("That path has characters nomount won't take", "bad"); return; }
    if (!(await confirmAction(
      "Stop keeping " + p + " visible?",
      "Hidden apps stop seeing it after the reload this runs. Apps already running keep their " +
      "view until they restart.",
      "Stop"))) return;
    await pubEdit("remove", p, btn);
  }
  function absorbable(r) {
    const c = findCheck(r, "zero-mount-posture");
    if (!c) return -1;
    // A tmpfs over the ROM is not a /data/adb mount, so the posture row passes it; absorb
    // takes it over at runtime all the same.
    const t = findCheck(r, "tmpfs-over-the-rom");
    const tmpfs = t && t.verdict === "fail" ? 1 : 0;
    if (c.verdict === "unmeasured") return -1;
    if (c.verdict === "pass" || c.verdict === "note" || c.verdict === "warn") return tmpfs;
    const m = c.evidence && c.evidence.match(/(\d+)\s+module mount\(s\) visible/);
    return m ? parseInt(m[1], 10) + tmpfs : -1;
  }
  async function refreshAbsorbed() {
    const box = $("abDone");
    if (!box) return;
    const r = await exec(
      "[ -e /data/adb/nomount/absorbed.list ] || exit 0; " +
      "while IFS= read -r l; do case \"$l\" in ''|'#'*) continue;; esac; " +
      "t=${l%%\t*}; s=${l#*\t}; " +
      "[ \"$t\" = \"$s\" ] && continue; " +
      "printf '%s\\t%s\\t%s\\n' \"$t\" \"$s\" \"$([ -e \"$s\" ] && echo live || echo gone)\"; " +
      "done < /data/adb/nomount/absorbed.list 2>/dev/null", READ
    );
    const rows = (r.stdout || "").split("\n").map(x => x.trim()).filter(Boolean);
    // errno, not the row count. A read that failed outright yields zero rows too, and
    // taking that as "no absorbed rules" states a measurement nobody made. -1 is the
    // not-measured value, and the metric says so rather than printing a number.
    ABSORBED_N = r.errno === 0 ? rows.length : -1;
    paintModuleMetric();
    if (r.errno !== 0) {
      box.innerHTML = '<div class="empty">Unknown: the list of mounts taken over could not be read.</div>';
      return;
    }
    if (!rows.length) { box.innerHTML = ""; return; }
    const owner = (s) => {
      const m = s.match(/\/data\/adb\/modules(?:_update)?\/([^/]+)/);
      return m ? m[1] : s;
    };
    box.innerHTML = `<div class="blk-head">Taken over · ${rows.length}</div>` +
      rows.map(function (l) {
        const p = l.split("\t"), tgt = p[0] || "", src = p[1] || "", live = p[2] === "live";
        return `<div class="row abrow"><span class="ab-main">` +
               `<div class="ab-path">${esc(tgt)}</div>` +
               `<div class="ab-why">from ${esc(owner(src))}` +
               (live ? "" : " · module no longer installed") + `</div>` +
               `</span><span class="tag ${live ? "vfs" : "off"}">` +
               (live ? "taken over" : "stale entry") + `</span></div>`;
      }).join("");
  }

  let ABSORBED_N = -1;
  let MOD_SERVED = -1;
  let MOD_PLANNED = -1;
  // Coverage is the thing the Suite exists to get right, so it goes on Status
  // rather than in a check nobody opens. Painted by whichever of refreshModules
  // and refreshAbsorbed finishes last: they run in parallel.
  function paintModuleMetric() {
    // Write the "?" rather than returning and leaving whatever is on screen. Both
    // refreshModules and refreshAbsorbed call this from the same Promise.all, so after a
    // pass whose module read failed, whichever of them finished second repainted the
    // previous pass's served count over the "?" the error arm had just written -- a stale
    // number presented as current.
    if (MOD_SERVED < 0) {
      $("mMod").textContent = "?";
      return;
    }
    if (GUARD_TRIPPED === true) {
      $("mMod").innerHTML = "0<small>paused · " + MOD_PLANNED + " planned</small>";
      return;
    }
    // Planned is not served: with the engine down or the Suite parked, nothing is.
    if (ENGINE_STATE && ENGINE_STATE !== "live") {
      $("mMod").innerHTML = "0<small>engine down · " + MOD_PLANNED + " planned</small>";
      return;
    }
    // "0 unserved" is the strongest claim this page makes: the module set is
    // fully covered. With no cached report -- absent audit.json, or service.sh
    // deleting it after a check that timed out or did not finish -- filtering an
    // empty list also yields 0, and the card asserted full coverage having
    // measured nothing. Unmeasured is not clean.
    //
    // The question is "is there a report", NOT `ranSection(CHECK,"plan")`: the
    // plan half emits a finding only when it HAS one, so a device whose module
    // set is perfectly clean produces zero plan checks and `sections` omits
    // "plan" entirely. Keying on that rendered "coverage unchecked" on exactly
    // the fully-covered device the metric exists to praise -- the inverse of
    // this bug. See check.rs's `ran()`, which cannot tell clean from absent.
    const measured = !!(CHECK && Array.isArray(CHECK.checks) && !otherBoot(CHECK));
    const unserved = measured
      ? allRows(CHECK).filter(function (c) { return c.name === "module content not served"; }).length
      : -1;
    // the bare number needs its word, or "4 0 unserved" reads as two figures
    const rest = [];
    if (ABSORBED_N > 0) rest.push(ABSORBED_N + " taken over");
    else if (ABSORBED_N < 0) rest.push("taken over unknown");
    rest.push(unserved < 0 ? "coverage unchecked" : unserved + " unserved");
    $("mMod").innerHTML = MOD_SERVED +
      "<small>of " + MOD_PLANNED + " live · " + rest.join(" · ") + "</small>";
  }

  async function refreshAbsorb() {
    await refreshAbsorbed();
    paintAbsorbChip();
  }
  // A Scan of this boot beats the cached report's one mount row, which misses a ROM tmpfs
  // and any bind made after the check: only a measured zero is painted as clean.
  let ABSORB_SCAN_N = null;
  // Something newer than the last Scan landed: drop its count and the rows it put up. What
  // Absorb printed stays.
  function forgetAbsorbScan() {
    ABSORB_SCAN_N = null;
    const box = $("abFound");
    if (box && box.dataset.from === "scan") {
      box.classList.add("u-hide");
      box.innerHTML = "";
      delete box.dataset.from;
    }
  }
  function paintAbsorbChip() {
    const chip = $("abchip");
    if (!chip) return;
    const scanned = ABSORB_SCAN_N !== null;
    const n = scanned ? ABSORB_SCAN_N : absorbable(CHECK);
    if (n < 0) { chip.textContent = " - "; chip.className = "chip"; return; }
    chip.textContent = n === 0 ? "none" : String(n);
    chip.className = n > 0 ? "chip info" : scanned ? "chip ok" : "chip";
  }

  async function abScan(btn) {
    const done = busy(btn, "Scanning...");
    const r = await nm("absorb --dry-run");
    const out = ((r.stdout || "") + (r.stderr || "")).trim();
    const box = $("abFound");
    box.classList.remove("u-hide");
    box.dataset.from = "scan";
    const lines = out.split("\n").map(x => x.trim()).filter(Boolean);
    if (!lines.length) {
      box.innerHTML = '<div class="empty">No answer from the scan.</div>';
    } else {
      if (r.errno === 0) {
        // Everything a real absorb would change. The "redundant" survey line names a mount
        // that its own "would drop redundant mount" line counts.
        ABSORB_SCAN_N = lines.filter(function (l) {
          return /^would (absorb|empty|drop redundant mount|release the hide on) /.test(l);
        }).length;
        paintAbsorbChip();
      }
      const KINDS = [
        [/^skipping the tmpfs over /, "off",  "left alone"],
        [/^skipping /,                "off",  "left alone"],
        [/^would skip directory bind /, "off", "needs --include-dirs"],
        [/^would drop redundant mount /, "info", "would unmount"],
        [/^would release the hide on /, "info", "would unhide"],
        [/^redundant /,               "vfs",  "already served"],
        [/^unused /,                  "off",  "not used"],
        [/^would absorb /,            "info", "would take over"],
        [/^would empty /,             "info", "would empty"],
        [/^nomount: LEAK /,           "info", "cannot be taken over"],
        [/^nomount absorb: \d+ my_\* mount\(s\) deferred/, "info", "deferred to next boot"],
      ];
      const owner = (s) => {
        const m = s.match(/\/data\/adb\/modules(?:_update)?\/([^/]+)/);
        return m ? m[1] : s;
      };
      box.innerHTML = lines.map(function (l) {
        let kind = null;
        for (var i = 0; i < KINDS.length && !kind; i++) if (KINDS[i][0].test(l)) kind = KINDS[i];
        if (!kind) {
          if (/^nomount absorb:/.test(l))
            return `<div class="empty">${esc(l.replace(/^nomount absorb:\s*/, ""))}</div>`;
          return `<div class="empty">${esc(l)}</div>`;
        }
        if (kind[2] === "cannot be taken over" || kind[2] === "deferred to next boot")
          return `<div class="row abrow"><span class="ab-main">` +
                 `<div class="ab-why">` +
                 esc(l.replace(/^nomount: LEAK /, "").replace(/^nomount absorb: /, "")) +
                 `</div></span><span class="tag ${kind[1]}">${kind[2]}</span></div>`;

        let rest = l.replace(kind[0], "");
        let why = "";
        const paren = rest.match(/\s*\(([^)]*)\)\s*$/);
        if (paren) { why = paren[1]; rest = rest.slice(0, paren.index); }
        const arrow = rest.split(" <- ");
        const path = arrow[0].trim();
        if (why === kind[2]) why = "";
        if (arrow[1]) why = (why ? why + " · " : "") + "from " + owner(arrow[1].trim());
        return `<div class="row abrow"><span class="ab-main">` +
               `<div class="ab-path">${esc(path)}</div>` +
               (why ? `<div class="ab-why">${esc(why)}</div>` : "") +
               `</span><span class="tag ${kind[1]}">${kind[2]}</span></div>`;
      }).join("");
    }
    done();
  }

  async function abAbsorb(btn) {
    // Only a Scan's zero is a reason to refuse; the cached report's is not.
    if (ABSORB_SCAN_N === 0) { toast("Nothing to take over (per the last Scan)", "ok"); return; }
    if (!(await confirmAction(
      "Take over other modules' mounts?",
      "Each bind another module made is re-served as a Prism injection and then unmounted. " +
      "The files still reach apps; the mounts stop existing. Hook-framework binds are left alone. " +
      "If another module ships the same file, that module's file is used instead. " +
      "To keep a module's mounts, choose Leave alone for it, then reboot.",
      "Take over"))) return;
    const done = busy(btn, "Taking over...");
    markDirty();
    const r = await nm("absorb");
    const out = [r.stdout, r.stderr].map(function (s) { return (s || "").trim(); }).filter(Boolean).join("\n");
    $("abFound").classList.remove("u-hide");
    delete $("abFound").dataset.from;
    $("abFound").innerHTML = `<div class="empty">${esc(out || "(no output)")}</div>`;
    const failed = absorbFailed(r);
    toast(absorbSaid(r) + (r.errno === 0 && (failed || (absorbedNone(out) && !absorbDeferred(out))) ? " · see output" : ""),
          r.errno === 0 && !failed ? "ok" : "bad");
    forgetAbsorbScan();
    forgetStealthProbe();
    done();
    await refreshAll().catch(refreshFailed);
    if (r.errno === 0) recheck();
  }
  // The deferred line is printed before absorb decides whether anything else was taken, so it
  // can sit alongside a summary that absorbed plenty. Only say nothing was absorbed when the
  // summary itself says so. The deferral is also conditional on the my_hookless trial, which
  // the old wording dropped - without the marker those mounts are not taken at the next boot
  // either, so promising "the next boot" was wrong on a default install.
  function absorbDeferred(out) { return /deferred to the pre-zygote pass/.test(out); }
  function absorbedNone(out) {
    return /nothing to absorb|nothing mounted over the ROM/.test(out) || /: 0 mount\(s\) absorbed/.test(out);
  }
  // The summary line's own count: absorb exits 0 with it.
  function absorbFailed(r) {
    return Number(((r.stdout || "").match(/^nomount absorb: \d+ mount\(s\) absorbed.*, (\d+) failed\b/m) || [])[1] || 0);
  }
  function absorbSaid(r) {
    if (r.errno !== 0) return failText(r);
    const out = (r.stdout || "") + (r.stderr || ""), none = absorbedNone(out), failed = absorbFailed(r);
    return (absorbDeferred(out)
      ? (none ? "Deferred: my_* mounts cannot be taken over while Android is running"
              : "Taken over, with my_* mounts deferred")
      : none ? "Nothing taken over" : "Mounts taken over") + (failed ? " · " + failed + " failed" : "");
  }

  async function woScan(btn) {
    const done = busy(btn, "Scanning...");
    const r = await nm("whiteout suggest");
    if (r.errno !== 0) {
      $("woFound").classList.remove("u-hide");
      $("woFound").innerHTML = '<div class="empty">Scan did not run: ' +
        esc((r.stderr || "").trim() || "the command failed") + "</div>";
      toast("Scan did not run", "bad");
      done();
      return;
    }
    const out = (r.stdout || "") + (r.stderr || "");
    const box = $("woFound");
    const cands = out.split("\n").map(x => x.trim()).filter(l => l.indexOf("\t") > 0);
    const notes = out.split("\n").map(x => x.trim())
      .filter(l => /^\(|^nothing to suggest/.test(l)).join(" ");
    box.classList.remove("u-hide");
    if (!cands.length) {
      box.innerHTML = `<div class="empty">${esc(notes || "Nothing found.")}</div>`;
      toast("Nothing to hide on this device", "ok");
    } else {
      box.innerHTML =
        `<div class="blk-head">Found · ${cands.length}</div>` +
        cands.map(l => {
          const p = l.split("\t")[0], why = l.split("\t")[1] || "";
          return `<div class="row abrow"><span class="ab-main">` +
                 `<div class="ab-path">${esc(p)}</div>` +
                 (why ? `<div class="ab-why">${esc(why.split(";")[0])}</div>` : "") + `</span>` +
                 `<button class="bx" title="Hide this path" aria-label="Hide this path" data-act="woadd" data-nmp="${esc(p)}">+</button></div>`;
        }).join("") +
        (notes ? `<div class="empty">${esc(notes)}</div>` : "");
      toast(cands.length + " candidate(s) found", "ok");
    }
    done();
  }
  document.getElementById("wobody").addEventListener("click", async ev => {
    const b = ev.target.closest('button[data-act="wodel"], button[data-act="woadd"]');
    if (!b) return;
    const p = b.getAttribute("data-nmp") || "";
    if (!WO_PATH_RE.test(p)) { toast("That path has characters nomount won't take", "bad"); return; }
    if (b.getAttribute("data-act") === "wodel") { woRemove(p, b); return; }
    const done = busy(b);
    const r = await woApply(p);
    if (r.errno === 0) { RULES = null; PLAN_BY_MODULE = null; }
    done(); refreshWhiteouts();
    if (r.errno === 0) {
      const row = b.closest(".row");
      if (row) row.remove();
      refreshStatus();
    }
  });

  function renderFilesFull() {
    const q = ($("vfsfilter").value || "").trim().toLowerCase();
    const f = q ? _files.filter(p => p.toLowerCase().indexOf(q) !== -1) : _files;
    $("vfsfull").innerHTML = !f.length ? '<div class="empty">(no match)</div>'
      : f.map(p => {
          const ov = /\/overlay\/[^\s]*\.apk$/.test(p);
          // The file name first and whole, its folder under it: an ellipsis at the end cut the
          // name, and every appfeature.xml looked the same.
          const cut = p.lastIndexOf("/");
          return `<div class="row"><span class="name mono fpath">` +
                 `<span class="fn">${esc(p.slice(cut + 1))}</span>` +
                 `<span class="dim fdir">${esc(p.slice(0, cut + 1))}</span></span>` +
                 `<span class="tag ${ov ? "ov" : "vfs"}">${ov ? "RRO" : "Prism"}</span></div>`;
        }).join("");
  }
  function toggleModules(h) {
    const on = h.classList.toggle("open");
    setExp(h);
    $("modules").classList.toggle("u-hide", !(on));
  }
  let rulesShown = false;
  let _fileView = false;
  function toggleFileView(btn) {
    _fileView = !_fileView;
    if (btn) btn.textContent = _fileView ? "By module" : "By file";
    // Same six panes toggleRules drives; both must respect the collapse or switching
    // view while the card is shut reveals the list under a closed header.
    $("vfsdirs").classList.toggle("u-hide", !(rulesShown && _fileView));
    $("vfsfull").classList.toggle("u-hide", !(rulesShown && _fileView));
    $("vfsfilterbar").classList.toggle("u-hide", !(rulesShown && _fileView));
    $("ruleslist").classList.toggle("u-hide", !(rulesShown && !_fileView));
    $("rulefilterbar").querySelector("#rulefilter").classList.toggle("u-hide", !!(_fileView));
    const gb = $("rulegroupBtn");
    if (gb) gb.classList.toggle("u-hide", !!(_fileView));
    if (_fileView) renderFilesFull();
  }

  async function loadRules() {
    const d = await ruleDump();
    if (!d.ok) {
      _rulesRaw = "";
      $("ruleslist").textContent = "unknown: the engine did not answer";
      $("rulecount").classList.add("u-hide");
      return;
    }
    _rulesRaw = d.raw;
    if (!_rulesRaw) {
      $("ruleslist").textContent = "no rules";
      $("rulecount").classList.add("u-hide");
      return;
    }
    filterRules();
  }
  async function toggleRules(h) {
    rulesShown = h.classList.toggle("open");
    setExp(h);
    $("rulefilterbar").classList.toggle("u-hide", !(rulesShown));
    $("rulecount").classList.toggle("u-hide", !(rulesShown));
    // The card has no id, so applyCardState's `.card.collapsed > :not(.card-h)` rule
    // never reaches these; visibility is only ever these explicit writes. Driving
    // three of the six left the By-file panes under a closed header.
    $("ruleslist").classList.toggle("u-hide", !(rulesShown && !_fileView));
    $("vfsdirs").classList.toggle("u-hide", !(rulesShown && _fileView));
    $("vfsfull").classList.toggle("u-hide", !(rulesShown && _fileView));
    $("vfsfilterbar").classList.toggle("u-hide", !(rulesShown && _fileView));
    $("ruleclearbar").classList.toggle("u-hide", !rulesShown);
    if (rulesShown) { $("ruleslist").textContent = "Loading..."; loadRules(); }
  }

  async function reloadRules(btn) {
    const svg = btn.querySelector("svg");
    btn.disabled = true; if (svg) svg.classList.add("spin");
    markDirty();
    const r = await nm("reload");
    toast(reloadSaid(r), r.errno === 0 ? "ok" : "bad");
    if (svg) svg.classList.remove("spin"); btn.disabled = false;
    await refreshAll().catch(refreshFailed);
    if (r.errno === 0 || r.errno === 3) recheck();
  }
  // What `nomount reload` did, from its summary line.
  function reloadSaid(r) {
    if (r.errno === 3) {
      // A partial reload: the rules that did apply are live, the named ones are not.
      const err = r.stderr || "";
      const named = err.split("\n").map(function (l) { return l.trim(); })
        .filter(function (l) { return /^nomount: (failed|rule refused for) /.test(l); })
        .map(function (l) { return l.replace(/^nomount: (failed |rule refused for )/, ""); });
      const n = Number((err.match(/WARNING (\d+) rule/) || [])[1] || named.length);
      return "Reloaded, but " + n + " rule" + (n === 1 ? "" : "s") + " could not be applied" +
             (named.length ? "\n" + named.join("\n") : "");
    }
    if (r.errno !== 0) return failText(r);
    const out = r.stdout || "";
    const m = out.match(/^nomount reload: \+(\d+) ~(\d+) -(\d+) rules, \+(\d+) -(\d+) binds/m);
    if (!m) return "Reloaded";
    const num = function (re) { return Number((out.match(re) || [])[1] || 0); };
    const did = [[Number(m[1]) + Number(m[4]), "added"], [Number(m[2]), "changed"],
                 [Number(m[3]) + Number(m[5]), "removed"]].filter(function (x) { return x[0] > 0; });
    const wait = num(/, (\d+) my_\* change\(s\) apply at the next boot/) +
      num(/^nomount: (\d+) public\.txt change\(s\) on absorbed paths apply at the next boot/m);
    const refused = num(/, (\d+) saved whiteout\(s\) refused by the safety check/);
    return ["Reloaded", did.length ? did.map(function (x, i) {
      return x[0] + (i ? " " : x[0] === 1 ? " file " : " files ") + x[1];
    }).join(", ") : wait ? "" : "nothing changed",
    wait ? wait + (wait === 1 ? " waits" : " wait") + " for a reboot" : "",
    refused ? refused + " hidden path" + (refused === 1 ? "" : "s") + " refused by the safety check" : ""]
      .filter(Boolean).join(" · ");
  }
  async function clearRules(btn) {
    // vfs clear drops the hidden-path whiteouts with every other live rule; only Reload or a
    // reboot puts them back.
    if (WO_EXPOSED < 0) await whiteoutSets();
    const n = WO_EXPOSED;
    if (!(await confirmAction(
      "Clear every injection rule?",
      "Every file your modules add outside my_* partitions disappears straight away and apps " +
      "see the stock ROM there; anything relying on an injected file may misbehave until you " +
      "put them back. my_* rules stay until the next boot, because those paths change only at " +
      "boot. Nothing is uninstalled: Reload brings the rest back, mounts taken over come back at " +
      "the next Take over, and a reboot restores all of it." +
      (n > 0 ? "\n\nThe " + n + " path" + (n === 1 ? "" : "s") + " you hid in Hiding → Hidden paths " +
               (n === 1 ? "becomes" : "become") + " visible to every app until you tap Reload."
       : n < 0 ? "\n\nAny path you hid in Hiding → Hidden paths becomes visible to every app " +
                 "until you tap Reload." : ""),
      "Clear rules"))) return;
    const done = busy(btn, "Clearing...");
    markDirty();
    const r = await nm("vfs clear");
    const kept = ((r.stdout || "").match(/kept \d+ my_\* rule\(s\) until the next boot/) || [""])[0];
    if (r.errno === 0) toast((r.stdout || "").replace(/^ok\b\s*/, "Rules cleared ").trim() || "Rules cleared", "ok");
    else toast(/could not be re-applied/.test(r.stderr || "")
                 ? "Rules cleared" + (kept ? " (" + kept + ")" : "") +
                   ", but the hide list could not be re-applied: those apps are not hidden"
                 : failText(r), "bad");
    RULES = null;
    PLAN_BY_MODULE = null;
    done();
    refreshAll().catch(refreshFailed);
  }
  async function pauseSuite(btn) {
    if (!(await confirmAction("Pause NoMount?",
      "After the next reboot NoMount serves nothing and hides nothing, so your hidden apps lose " +
      "their protection. Until then everything works as usual. " +
      "You can resume here at any time.", "Pause"))) return;
    const done = busy(btn);
    markDirty();
    const r = await nm("guard pause");
    done();
    toast(r.errno === 0 ? "Pauses at the next reboot" : failText(r), r.errno === 0 ? "ok" : "bad");
    await refreshGuard(); refreshIncident();
    if (r.errno === 0) rebootDevice(null, "NoMount pauses at the next reboot.");
  }
  async function resumeSuite(btn) {
    const done = busy(btn);
    markDirty();
    const r = await nm("guard resume");
    const now = /no reboot needed/.test(r.stdout || "");
    done();
    toast(r.errno !== 0 ? failText(r) : now ? "Resumed. Nothing had stopped yet" : "Resumed · reboot to finish",
          r.errno === 0 ? "ok" : "bad");
    await refreshGuard(); refreshIncident();
    if (r.errno === 0 && !now) rebootDevice(null, "NoMount is resumed. It comes back on at the next boot.");
  }
  // Why no module is offered, by the word `guard suspects` prints.
  const NO_SUSPECT = {
    "engine": "The phone stopped while the installer loaded the engine module, so no other module is named here.",
    "crash": "The kernel crashed in the Suite's own engine, so no other module is named here.",
    "no-good-boot": "No good boot is on record to compare with, so no module can be named.",
    "suite": "The Suite itself changed since the last good boot, so no other module is named here.",
    "kernel": "The kernel changed since the last good boot, so no module is named here.",
    "nothing": "No module is new or updated since the last good boot.",
    "off": "The modules that changed since the last good boot are already off or removed.",
    "no-record": "There is no record of the failed boots, so no module can be named.",
  };
  let SUSPECTS = [];
  // The modules that changed since the last good boot, each with a button to turn it off.
  async function refreshSuspects() {
    const r = await nm("guard suspects");
    const box = $("gfix");
    if (GUARD_TRIPPED !== true || GUARD_PAUSED === true) return;
    const rows = (r.stdout || "").split("\n").map(function (l) { return l.split("\t"); });
    SUSPECTS = rows.filter(function (f) { return f[0] === "suspect" && f.length >= 5; }).map(function (f) {
      return { id: f[1], isNew: f[2] === "new", waiting: f[3] === "1", name: f.slice(4).join(" ") };
    });
    const none = (rows.filter(function (f) { return f[0] === "none"; })[0] || [])[1];
    const note = function (t) { return '<p class="note">' + esc(t) + "</p>"; };
    let h = "";
    if (SUSPECTS.length) {
      h = '<div class="blk-head">Changed since the last good boot</div>' +
        note(SUSPECTS.length > 1
          ? "One of these may be the cause. Which one cannot be told, so turn off one per try."
          : "This may be the cause, but that is not certain.") +
        (rows.some(function (f) { return f[0] === "android"; })
          ? note("Android changed too, so it may also be the update.") : "") +
        SUSPECTS.map(function (s, i) {
          return '<div class="blk"><span class="bmid"><span class="bn">' + esc(s.name) + "</span>" +
            '<span class="bs">' + (s.isNew ? "New" : "Updated") + (s.waiting ? " · another update is waiting" : "") +
            '</span></span><button class="act u-btn-tight" data-act="turnOff" data-arg="' + i + '">Turn off</button></div>';
        }).join("");
    } else if (r.errno === 0 && NO_SUSPECT[none]) {
      h = note(NO_SUSPECT[none]);
    }
    box.innerHTML = h;
    box.classList.toggle("u-hide", !h);
  }
  // The next boot starts from a full count when the one-boot probation could not be written.
  function backOn(what, r) {
    return what + " The Suite comes back on at the next boot." +
      (/Could not start the one-boot probation/.test(r.stdout || "")
        ? " It then takes two failed boots, not one, to park it again." : "");
  }
  let TURNING = false;
  async function turnOff(btn, i) {
    const s = SUSPECTS[Number(i)];
    if (!s || TURNING) return;
    if (!(await confirmAction("Turn off " + s.name + "?",
      "It may be the cause, but that is not certain. The module is turned off and the Suite comes back " +
      "at the next boot. If that boot fails, the Suite parks again. To turn the module on again, use " +
      "the module list in your root manager." +
      (s.waiting ? " Its waiting update is installed too, but stays off." : ""),
      "Turn off"))) return;
    const done = busy(btn, "Turning off...");
    TURNING = true;
    markDirty();
    const r = await nm("guard rearm --turn-off " + shq(s.id));
    TURNING = false;
    done();
    if (r.errno !== 0) {
      toast("Could not turn the module off. " +
            ((r.stderr || "").trim().split("\n")[0].replace(/^Error: /, "") || "the change was refused"), "bad");
    } else {
      toast("Module turned off · reboot to finish", "ok");
    }
    RULES = null;
    refreshGuard(); refreshIncident();
    if (r.errno === 0) rebootDevice(null, backOn("The module is off.", r));
  }
  async function rearm(btn) {
    if (!(await confirmAction(
      "Re-arm the bootloop guard?",
      "The record of the boot that failed is kept as incident.prev, and Copy incident on the " +
      "card still works until the next one. The Suite stays off until you reboot, and if " +
      "that boot fails, it parks again.",
      "Re-arm"))) return;
    btn.disabled = true;
    // Branch on the result. The toast is what the user reads before rebooting, so
    // announcing "re-armed" on an rm that failed -- a denial, a read-only /data -- sent
    // them into a reboot still parked. refreshGuard() repaints afterwards, but by then
    // they have already acted on the toast.
    markDirty();
    const r = await nm("guard rearm");
    if (r.errno === 0) {
      toast("Guard re-armed · reboot to finish", "ok");
      btn.disabled = false; refreshGuard(); refreshIncident();
      rebootDevice(null, backOn("The guard is re-armed.", r));
      return;
    } else {
      toast("Could not re-arm the guard; it is still parked. " +
            ((r.stderr || "").trim().split("\n")[0] || "the delete was refused"), "bad");
    }
    btn.disabled = false; refreshGuard(); refreshIncident();
  }
