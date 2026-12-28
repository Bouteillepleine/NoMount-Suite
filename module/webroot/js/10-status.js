  "use strict";

  function vpath(l) {
    let s = String(l).trim();
    s = s.replace(/\s\[UID:\s*\d+\]$/, "");
    if (s.endsWith(" (public)")) s = s.slice(0, -9);
    const i = s.lastIndexOf(" -> ");
    if (i >= 0) return s.slice(0, i).trim();
    if (s.endsWith(" (whiteout)")) s = s.slice(0, -11);
    else if (s.endsWith(" (virtual dir)")) s = s.slice(0, -14);
    return s.trim();
  }
  function ruleDump() {
    if (RULES) return RULES;
    RULES = nm("vfs list").then(function (r) {
      const lines = r.errno === 0
        ? r.stdout.split("\n").map(x => x.trim())
            .filter(x => x && x.startsWith("/")) : [];
      // The bridge's own failure (exec timed out, or returned no result) says nothing about
      // the engine, and is not kept: the next refresh asks again.
      if (r.errno === -1) RULES = null;
      const d = {
        ok: r.errno === 0,
        noAnswer: r.errno === -1,
        raw: (r.stdout || "").trim(),
        err: (r.stderr || "").trim(),
        lines: lines,
        rules: lines.filter(l => !l.includes("(virtual dir)")).length,
        injects: lines.filter(l => !l.includes("(virtual dir)") && !l.includes("(whiteout)"))
                      .map(vpath),
      };
      d.rro = d.injects.filter(t => /\/overlay\/[^\s]*\.apk$/.test(t));
      return d;
    });
    return RULES;
  }

  // Not hiding from any app is not a clean state: the Suite then hides module content
  // from nobody, which is the one thing the user installed it to do.
  // The glyph changes with the state, not only the colour: attention and broken share one blue.
  const HERO_DOT = { ok: ["dot ok", "All good"], info: ["dot info", "Needs a look"],
                     down: ["dot info down", "Not running"], off: ["dot off", "Checking"] };
  function heroDot(kind) {
    const d = $("dot"), v = HERO_DOT[kind] || HERO_DOT.off;
    d.className = v[0];
    d.setAttribute("aria-label", v[1]);
  }
  // Green also needs a settled report and a hide list that was read: no report, an
  // unmeasured one, or an unread hide list is not clean. Without a settled report while a
  // check is being made, the dot says so rather than asking for a look.
  function paintHeroDot() {
    if (HERO_CLEAN === null) return;
    const settled = reportSettled(CHECK);
    if (HERO_CLEAN && settled && HIDDEN_APPS > 0) heroDot("ok");
    else heroDot(HERO_CLEAN && !settled && CHECK_RUNNING ? "off" : "info");
  }
  function paintHideLine() {
    paintKsuGap();
    const line = $("hideline");
    if (!line || HIDDEN_APPS === null) return;
    // Parked or engine down, the list hides nothing, so a count would overstate.
    const off = GUARD_TRIPPED === true || ENGINE_LIVE === false;
    line.classList.toggle("u-hide", off);
    if (off) return;
    if (HIDDEN_APPS > 0) {
      $("hideTxt").innerHTML = "<b>Hidden from " + HIDDEN_APPS + " app" + (HIDDEN_APPS > 1 ? "s" : "") + "</b>";
      $("hideDot").className = "hl-dot ok";
    } else if (HIDDEN_APPS === 0) {
      $("hideTxt").innerHTML = "<b>Not hiding from any app yet</b> <span class=\"age\">· Choose apps</span>";
      $("hideDot").className = "hl-dot";
    } else {
      $("hideTxt").innerHTML = "<b>Hide list could not be checked</b>";
      $("hideDot").className = "hl-dot";
    }
    paintHeroDot();
  }
  // Why no engine answers: the word this boot's loader left, or another NoMount in the kernel.
  async function engineMiss() {
    const r = await exec("b=$(/system/bin/cat /proc/sys/kernel/random/boot_id 2>/dev/null); " +
      "{ read -r w k < /data/adb/nomount/.lkm.why; } 2>/dev/null; " +
      '[ -n "$b" ] && [ "$w" = "$b" ] && { echo "$k"; exit 0; }; ' +
      "[ -d /sys/module/nomount ] && [ ! -e /sys/module/nomount/initstate ] && echo builtin; true", READ);
    return (r.stdout || "").trim();
  }
  const MISS_TEXT = {
    builtin: ["Another NoMount built in",
      "this kernel has another NoMount built in, and the Suite’s engine cannot run beside it. Use a kernel without it."],
    pruned: ["Engine module not loaded",
      "the kernel changed, and the Suite kept only the engine for the old one. Reinstall the Suite zip, then reboot."],
    generation: ["Engine module not loaded",
      "this version of the Suite has no engine for this kernel. Update the Suite, then reboot."],
  };
  async function refreshStatus() {
    const gen = ++STATUS_GEN;
    const d = await ruleDump();
    if (gen !== STATUS_GEN) return d.rules;
    HERO_CLEAN = null;
    const wasLive = ENGINE_LIVE, wasState = ENGINE_STATE;
    ENGINE_LIVE = d.ok;
    paintHideLine();
    const e0 = d.err || "";
    ENGINE_STATE = d.ok ? "live"
      : /socket was denied/.test(e0) ? "denied"
      : /no NoMount engine/.test(e0) ? "absent"
      : /cannot open the NoMount netlink socket/.test(e0) ? "unreachable"
      : /refused this dump \(errno \d+\)/.test(e0) ? "refused"
      : "error";
    paintHealthLine(CHECK);
    if (wasLive !== d.ok || wasState !== ENGINE_STATE) {
      if (!CHECK_RUNNING) renderCheck(CHECK);
      refreshStealth();
    }
    if (REARMED && (d.ok ? d.rules === 0 : ENGINE_STATE === "absent")) {
      $("state").textContent = PAUSE_NEXT ? "Paused" : "Reboot to finish";
      $("substate").textContent = PAUSE_NEXT
        ? "NoMount stays paused after a reboot. To bring it back, tap Resume first."
        : "NoMount comes back on at the next boot.";
      if (PAUSE_NEXT) addAction($("substate"), "resumeSuite", "Resume");
      else addAction($("substate"), "rebootDevice", "Reboot");
      heroDot("down");
      $("mRules").textContent = " - ";
      $("mOv").textContent = " - ";
      return 0;
    }
    // A paused or parked boot loads no engine module, so its absence is not the news.
    const offNow = GUARD_TRIPPED === true && /no NoMount engine/.test(d.err || "");
    if (!d.ok && !offNow) {
      const miss = ENGINE_STATE === "absent" ? await engineMiss() : "";
      if (gen !== STATUS_GEN) return 0;
      // nm already tells the three cases apart on stderr. Reading only errno asserted the
      // worst one -- "no kernel driver" -- over an SELinux denial on the netlink socket,
      // where the engine is usually live and injecting.
      const e = d.err || "";
      const refusedErrno = e.match(/refused this dump \(errno (\d+)\)/);
      // Down is measured broken; the rest leave the engine's state unknown.
      let down = true;
      if (d.noAnswer) {
        down = false;
        $("state").textContent = "No answer";
        $("substate").textContent =
          "The root manager did not return this page's command, so the engine's state is " +
          "unknown. Press refresh to ask again.";
      } else if (/socket was denied/.test(e)) {
        down = false;
        $("state").textContent = "Engine unreachable";
        $("substate").textContent =
          "SELinux denied this page the netlink socket, so the engine could not answer. " +
          "Injections may well be live. The check in Checks runs outside this page and can tell.";
        addAction($("substate"), "showTab", "Open Checks", "diag", "nb-diag");
      } else if (Object.prototype.hasOwnProperty.call(MISS_TEXT, miss)) {
        $("state").textContent = MISS_TEXT[miss][0];
        $("substate").textContent = MISS_TEXT[miss][1];
        addAction($("substate"), "showBootLog", "Boot log");
      } else if (/no NoMount engine/.test(e) && (await zipVariant()) === "lkm") {
        if (gen !== STATUS_GEN) return 0;
        // The zip carries the engine as a module, and none of them loaded on this kernel.
        $("state").textContent = "Engine module not loaded";
        $("substate").textContent =
          "The NoMount module did not load on this kernel, so nothing is being injected. " +
          "Flash a kernel with NoMount built in, or put a nomount.ko built for this kernel " +
          "at /data/adb/nomount/nomount.ko, then reboot. boot.log says which KMI was tried.";
        addAction($("substate"), "showBootLog", "Boot log");
      } else if (/no NoMount engine/.test(e) && ZIP_VARIANT === null) {
        if (gen !== STATUS_GEN) return 0;
        $("state").textContent = "No engine";
        $("substate").textContent =
          "Neither the kernel nor a loaded module provides the NoMount engine, so nothing is " +
          "being injected. boot.log says what this boot tried.";
        addAction($("substate"), "showBootLog", "Boot log");
      } else if (/no NoMount engine/.test(e)) {
        $("state").textContent = "No kernel driver";
        $("substate").textContent =
          "This kernel was not built with NoMount. Flash one that was, or the release " +
          "zip, which carries the engine as a module, then reboot. " +
          "Nothing is being injected. Prebuilt OnePlus kernels: " +
          "github.com/Bouteillepleine/OnePlus-BakaSu_NMS/releases · " +
          "source: github.com/Bouteillepleine/NoMount-Suite";
      } else if (/ended early|list is incomplete|list above is INCOMPLETE|refused this dump (at its end|partway)|dump with a truncated/.test(e)) {
        down = false;
        $("state").textContent = "Rule list incomplete";
        $("substate").textContent =
          "The engine's rule list was cut off mid-read (rules were changing), so its state is " +
          "unknown, not missing. Press refresh to ask again.";
      } else if (/did not answer|no answer from the kernel/.test(e)) {
        down = false;
        $("state").textContent = "Engine slow to answer";
        $("substate").textContent =
          "The rule list timed out, so its state is unknown. Press refresh to ask again.";
      } else if (/refused this dump - unsupported/.test(e)) {
        $("state").textContent = "Engine too old";
        $("substate").textContent =
          "The engine refused the rule-list request, so it predates this Suite. Flash a " +
          "kernel built from a current NoMount ref.";
      } else if (refusedErrno) {
        down = false;
        $("state").textContent = "Engine refused the rule list";
        $("substate").textContent =
          "The engine is up but refused the rule list (errno " + refusedErrno[1] + "), so " +
          "what it serves is unknown. Press refresh to ask again; boot.log or dmesg may say why.";
        addAction($("substate"), "showBootLog", "Boot log");
      } else if (/no webui env/.test(e)) {
        down = false;
        $("state").textContent = "No root manager";
        $("substate").textContent =
          "This page only works inside a root manager's WebUI, which runs its commands.";
      } else if (/cannot open the NoMount netlink socket/.test(e)) {
        $("state").textContent = "Engine unreachable";
        $("substate").textContent =
          "The engine did not answer. boot.log may say why.";
        addAction($("substate"), "showBootLog", "Boot log");
      } else {
        $("state").textContent = "Suite not running";
        $("substate").textContent =
          "The nomount binary could not be run" + (e ? ": " + e.split("\n")[0] : "") +
          ". Re-flash the Suite zip.";
      }
      heroDot(down ? "down" : "info");
      $("mRules").textContent = " - ";
      $("mOv").textContent = " - ";
      return 0;
    }
    $("mRules").textContent = d.ok ? d.injects.length : " - ";
    $("mOv").textContent = d.ok ? d.rro.length : " - ";
    if (GUARD_TRIPPED === true && GUARD_PAUSED) {
      $("state").textContent = "Paused";
      $("substate").textContent = "nothing is served or hidden";
      addAction($("substate"), "resumeSuite", "Resume");
      heroDot("down");
      return d.rules;
    }
    if (GUARD_TRIPPED === true) {
      $("state").textContent = "Disabled";
      $("substate").textContent =
        "The bootloop guard tripped. " + GUARD_HINT;
      heroDot("down");
      return d.rules;
    }
    $("state").textContent = "Active";
    if (d.rules > 0) {
      // -1 until the plan is read: green needs the plan-versus-live comparison to have run.
      let pending = -1, pendingMy = 0;
      try {
        // As sets: absorbed rules and durable whiteouts are live but not planned, and a
        // count comparison let them hide the same number of unserved planned files.
        const p = await planByModule();
        if (p) {
          const live = new Set(d.lines.map(vpath));
          const unserved = [...p.planned].filter(function (t) { return !live.has(t); });
          pending = unserved.length;
          // Reload skips my_* targets, so only a reboot serves these.
          pendingMy = unserved.filter(function (t) { return MY_PART_RE.test(t); }).length;
        }
      } catch (e) {  }
      if (gen !== STATUS_GEN) return d.rules;
      PENDING_MY = pendingMy;
      // The hero used to paint green from the rule count alone, so it read "Active · modules
      // injected" with a green dot while the findings list directly below said three things
      // needed attention. Injection working and nothing being wrong are different questions.
      const attn = checkAttention();
      const bits = [];
      if (pending > 0) {
        const now = pending - pendingMy;
        if (now > 0) bits.push(`${now} planned file${now > 1 ? "s" : ""} not served yet. Press Reload`);
        if (pendingMy > 0) {
          bits.push(`${pendingMy} my_* file${pendingMy > 1 ? "s" : ""} not served until the next boot. Reboot`);
        }
      } else if (pending < 0) {
        bits.push("plan unreadable, so whether every planned file is served is unknown");
      }
      if (attn > 0) {
        bits.push(`${attn} finding${attn > 1 ? "s" : ""} · see Checks`);
      }
      if (PAUSE_NEXT) bits.push("pauses at the next reboot");
      $("substate").textContent = bits.length ? "modules injected · " + bits.join(" · ")
                                              : "modules injected";
      if (pendingMy > 0) addAction($("substate"), "rebootDevice", "Reboot");
      // Green means measured and nothing to look at; a finding is attention, not clean.
      HERO_CLEAN = pending === 0 && attn === 0;
      paintHeroDot();
      return d.rules;
    }
    let ships = -1, planned = -1, my = 0;
    try {
      const p = await planByModule();
      if (p) {
        ships = p.expectLive; planned = p.total;
        my = [...p.planned].filter(function (t) { return MY_PART_RE.test(t); }).length;
      }
    } catch (e) {  }
    if (gen !== STATUS_GEN) return d.rules;
    if (ships === 0) {
      PENDING_MY = 0;
      $("substate").textContent = planned > 0
        ? "nothing to inject: this device's module content is served by real binds"
        : "nothing to inject: no module provides files";
      HERO_CLEAN = checkAttention() === 0;
      paintHeroDot();
    } else if (ships > 0) {
      // The plan ships files and the engine holds nothing: measured, and NOT healthy. This
      // painted green while the `ships === -1` case below - where the plan could not even be
      // read - correctly painted amber, i.e. a known-bad device looked better than an
      // unknown one. Reachable from this page's own Clear rules button.
      // Reload skips my_* targets, so only a reboot serves these.
      const now = Math.max(0, ships - my);
      PENDING_MY = Math.min(my, ships);
      $("substate").textContent = "no rules" +
        (now > 0 ? " · " + now + " planned file" + (now > 1 ? "s" : "") + " not served yet. Press Reload" : "") +
        (PENDING_MY > 0 ? " · " + PENDING_MY + " my_* file" + (PENDING_MY > 1 ? "s" : "") +
          " not served until the next boot. Reboot" : "");
      if (PENDING_MY > 0) addAction($("substate"), "rebootDevice", "Reboot");
      heroDot("info");
    } else {
      $("substate").textContent = "no rules";
      heroDot("info");
    }
    return d.rules;
  }

  async function refreshDevice() {
    const r = await exec('echo "$(getprop ro.product.marketname)|$(getprop ro.product.manufacturer)|$(getprop ro.product.model)|$(getprop ro.build.version.release)|$(getprop ro.build.version.sdk)|$(uname -r)"', READ);
    const p = (r.stdout || "").trim().split("|");
    const name = (p[0] && p[0].trim()) ? p[0] : (((p[1] ? p[1] + " " : "")) + (p[2] || " - "));
    $("dModel").textContent = name || " - ";
    $("dAndroid").textContent = p[3] || " - ";
    $("dApi").textContent = p[4] || " - ";
    $("dKernel").textContent = p[5] || " - ";
  }
  let STEALTH_PROBE = null;
  // The probe counts real mounts, so anything that REMOVES one has to drop the memo
  // or the posture card keeps reporting the mounts absorb just took away.
  function forgetStealthProbe() {
    STEALTH_PROBE = null;
  }
  function stealthProbe() {
    if (STEALTH_PROBE) return STEALTH_PROBE;
    STEALTH_PROBE = (async function () {
      // The exec this page gets can arrive with no PATH at all, so every reading here once
      // came back empty and the card said "Fully mountless" having measured none of it.
      // Set PATH once, mark anything unmeasured with '?' rather than letting it fall
      // through as a clean value, and finish with a trailer: the exit status of a run of
      // `echo`s is the last echo's, so r.errno could never report this.
      const r = await exec(
        'export PATH=/system/bin:/system/xbin:/vendor/bin; ' +
        'q() { v=$(eval "$2" 2>/dev/null); case "$v" in "") v="?";; esac; echo "$1=$v"; }; ' +
        'fl=$(/data/adb/ksud feature list 2>/dev/null) || fl=; ' +
        'case "$fl" in "") sc="?";; *) sc=$(echo "$fl" | grep su_compat | grep -q ENABLED && echo 1 || echo 0);; esac; echo "sucompat=$sc"; ' +
        'echo "ksud=$([ -x /data/adb/ksud ] && echo 1 || echo 0)"; ' +
        'q fp "getprop ro.build.fingerprint"; ' +
        'q se "getenforce"; ' +
        'q bootid "cat /proc/sys/kernel/random/boot_id"; ' +
        'echo "done=1";', READ
      );
      const kv = {};
      r.stdout.split("\n").forEach((l) => { const i = l.indexOf("="); if (i > 0) kv[l.slice(0, i)] = l.slice(i + 1).trim(); });
      return { ok: r.errno === 0 && kv.done === "1", kv: kv };
    })();
    return STEALTH_PROBE;
  }
  async function refreshStealth() {
    const probe = await stealthProbe();
    const kv = probe.kv;
    const sucompat = kv.sucompat === "1";
    const noKsud = kv.ksud !== "1";

    const mrows = ["zero-mount-posture", "tmpfs-over-the-rom", "foreign-mount-over-the-rom"].map(checkById);

    const byDesign = (function () {
      const c = mrows[0];
      if (!c || !c.evidence) return 0;
      const d = c.evidence.match(/(\d+)\s+left by design/);
      return d ? parseInt(d[1], 10) : 0;
    })();
    const byChoice = !!(mrows[0] && /left by design or by your choice/.test(mrows[0].evidence || ""));
    const ourBinds = (function () {
      const c = mrows[0];
      if (!c || !c.evidence) return 0;
      if (c.verdict !== "note" && c.verdict !== "warn") return 0;
      const v = c.evidence.match(/(\d+)\s+module mount\(s\) visible/);
      return v ? parseInt(v[1], 10) : 0;
    })();
    // `ourBinds` is parsed from the zero-mount check's own "N module mount(s) visible"
    // evidence, and that check measured the app-visible mount table.
    // A report from a previous boot describes mounts that may be gone or new, and a report
    // with no plan section never looked at other namespaces or unabsorbed module mounts:
    // neither can say "clean".
    const stale = !!(CHECK && CHECK.boot && kv.bootid && kv.bootid !== "?" && CHECK.boot !== kv.bootid);
    const planRan = !!(CHECK && (CHECK.sections || []).indexOf("plan") >= 0);
    const measured = !stale && planRan &&
      mrows.every(function (c) { return c && c.verdict !== "unmeasured"; });
    // A module mount replicated into zygote's namespace is inherited by every app, even
    // though this namespace's three mount rows pass; an unabsorbed module mount is visible.
    const nsRows = allRows(CHECK).filter(function (c) {
      return (c.name === "foreign mount in another namespace" || c.name === "module mount not absorbed") &&
        (c.verdict === "warn" || c.verdict === "fail");
    });
    const bad = mrows.filter(function (c) { return c && (c.verdict === "fail" || c.verdict === "reboot"); })
      .concat(nsRows);
    const fmnt = measured ? bad.length : -1;

    // '?' is the probe saying it could not read this, which the "" path already treats as
    // not-measured. Folding them keeps one meaning for one empty string.
    const fp = kv.fp === "?" ? "" : (kv.fp || "");
    const se = kv.se === "?" ? "" : (kv.se || "").trim();
    const keyMatch = fp === "" ? null : fp.match(/test-keys|dev-keys|userdebug|:eng\//);
    const seTell = se !== "" && se !== "Enforcing";
    const tells = [];
    if (keyMatch) tells.push("build keys");
    if (seTell) tells.push("SELinux " + se);

    // sucompat is KernelSU answering `su` from inside the kernel, so there is no su file to find.
    // A half-width tile fits about 10 characters of the phone's monospace.
    $("mSu").innerHTML = kv.done !== "1" ? 'unknown <small>probe did not run</small>'
      : noKsud ? 'unknown <small>no KernelSU-family manager here</small>'
      : kv.sucompat === "?" ? 'unknown <small>probe did not run</small>'
      : sucompat ? 'in kernel <small>no su file to find</small>'
      : 'off <small>KernelSU sucompat is off</small>';

    const rows = [
      sucompat ? { k: "su", v: "built into kernel", t: "vfs" }
        : noKsud || kv.sucompat === "?" ? { k: "su", v: "not measured", t: "off" }
        : { k: "su", v: "not from the kernel", t: "off" },
    ];
    rows.push(fmnt > 0 ? { k: "Real mounts", v: fmnt + " finding" + (fmnt > 1 ? "s" : "") + " · open Checks", t: "info" }
            : fmnt < 0 ? { k: "Real mounts", v: "not measured", t: "off" }
            : ourBinds > 0
              ? { k: "Real mounts", v: ourBinds + " of ours · my_* bind" + (ourBinds > 1 ? "s" : ""),
                  t: "info" }
            : byDesign > 0
              ? { k: "Real mounts", v: "none of ours · " + byDesign + (byChoice ? " left alone" : " left by design"), t: byChoice ? "info" : "vfs" }
              : { k: "Real mounts", v: "none", t: "vfs" });
    rows.push({ k: "Build keys",
                v: fp === "" ? "n/a" : keyMatch ? keyMatch[0].replace(/^:|\/$/g, "") + " · tell" : "release-keys",
                t: fp === "" ? "off" : keyMatch ? "info" : "vfs" });
    rows.push({ k: "SELinux", v: se || "n/a", t: seTell ? "info" : (se ? "vfs" : "off") });
    $("posture").innerHTML = rows.map((x) =>
      `<div class="row"><span class="name">${x.k}</span><span class="tag ${x.t}">${esc(x.v)}</span></div>`
    ).join("");

    let told = false;
    const say = function (kind, title, desc, note) {
      if (tells.length && !told) {
        kind = "info";
        note += " Also readable by a scanner, whatever the mount table says: " +
                tells.map(esc).join(", ") + ".";
      }
      $("shield").className = "shield " + kind;
      $("stealthT").textContent = title;
      $("stealthD").textContent = desc;
      $("stealthNote").innerHTML = note;
      if (kind !== "clean") {
        let pref = null;
        try { pref = localStorage.getItem("nmcol:cardPosture"); } catch (e) {}
        const card = $("cardPosture");
        if (pref === null && card && card.classList.contains("collapsed")) {
          card.classList.remove("collapsed");
          const ch = card.querySelector(".card-h");
          if (ch) { ch.classList.add("open"); setExp(ch); }
        }
      }
    };
    if (engineDown(CHECK)) {
      say("info", "The engine isn’t running", "nothing is being injected",
        "There are no mounts because there is nothing being served. This card cannot say " +
        "anything about how you look to an app until the engine answers. Open " +
        "<b>Checks</b>.");
    } else if (guardTripped(CHECK) && GUARD_PAUSED) {
      say("info", "Paused by you", "until you resume", esc(PAUSE_HINT));
    } else if (guardTripped(CHECK)) {
      say("info", "Paused by the bootloop guard", "nothing is being injected",
        "The guard parked the Suite, so there is nothing being served to look at. " +
        esc(GUARD_HINT));
    } else if (!probe.ok) {
      // Ahead of every "clean" arm on purpose: without this, a probe that read nothing
      // fell through to "Fully mountless".
      say("info", "Could not check what apps can see", "the probe could not read this device",
        "None of the readings on this card ran here, so this says nothing either way - " +
        "it is not a clean result. This is usually a shell with no <code>PATH</code>. The " +
        "check in Checks runs outside this page and measures the same thing.");
    } else if (fmnt > 0) {
      const owner = bad.map(function (c) { return c.owner; }).filter(Boolean).join(", ");
      say("info", "Something is mounting over the ROM",
        owner ? "from " + owner : fmnt + " finding(s) in the mount table",
        esc(redactUids(bad.map(function (c) { return c.meaning || c.name; }).join(" "))) +
        " Open <b>Checks</b>: it names each one, who caused it, and what " +
        "you can do about it.");
    } else if (ourBinds > 0) {
      say("info", "Our own my_* binds are visible",
        ourBinds + " real bind" + (ourBinds > 1 ? "s" : "") + " any app can read",
        esc(redactUids((mrows[0] && (mrows[0].meaning || mrows[0].evidence)) || "")) +
        " Open <b>Checks</b>.");
    } else if (fmnt < 0) {
      say("info", "Mounts not checked yet", "no check has read the mount table yet",
        "Nothing has read the mount table here yet, so this says nothing either " +
        "way. Open <b>Checks</b>.");
    } else if (tells.length) {
      told = true;
      say("info", "Residual tells present", tells.join(" · "),
        "Mount surface is clean, but a scanner can still read: " + tells.map(esc).join(", ") +
        ". These are properties and boot state, not mounts; nothing on this page changes them.");
    } else {
      const how =
        "Injections and RRO overlays are both Prism (<b>no overlayfs</b>, no tmpfs)" +
        (sucompat ? " and su is sucompat" : "") +
        ". Root and apps see the <b>same</b> mount table, so there is no gap to flag." +
        (CHECK && CHECK.ts ? " Mount readings from the check " + esc(auAge(CHECK.ts)) + "." : "");
      if (ourBinds > 0) {
        const them = ourBinds > 1 ? "them" : "it";
        say("clean", "Mountless · " + ourBinds + " my_* bind" + (ourBinds > 1 ? "s" : ""),
          (ourBinds > 1 ? "these are" : "this is") + " served by a real bind, by design",
          how + " The exception is <code>my_*</code>: served by a real bind unless the " +
          "<code>my_hookless</code> trial is on, so apps reading <code>mountinfo</code> see " +
          them + ". Default here, nothing broken.");
      } else if (byDesign > 0 && byChoice) {
        say("info", byDesign + " module mount" + (byDesign > 1 ? "s" : "") + " left alone",
          "apps and detectors can see " + (byDesign > 1 ? "them" : "it"),
          "Your settings leave these in place. Change that in Rules, under Mounts and modules.");
      } else if (byDesign > 0) {
        say("clean", "Mountless · " + byDesign + " mount" + (byDesign > 1 ? "s" : "") + " by design",
          "the Suite adds none it can avoid; " + byDesign + " left in place on purpose",
          how + " What is left is a hook framework's own bind, which NoMount never " +
          "takes over: a broken hook fails at the next app install, not at boot. Apps can see " +
          (byDesign > 1 ? "them" : "it") + ".");
      } else {
        say("clean", "Fully mountless", "no mounts for apps to find", how);
      }
    }
  }

  async function refreshGuard() {
    const cr = await exec(
      "if [ -e /data/adb/nomount/bootcount ]; then cat /data/adb/nomount/bootcount; else echo 0; fi", READ
    );
    const dr = await exec("D=/data/adb/nomount/disabled; [ -e $D ] || { [ -e /data/adb/nomount/pause-next ] && echo next || echo 0; exit 0; }; " +
      "/system/bin/grep -q '^paused' $D 2>/dev/null && echo paused || echo 1", READ);
    // Armed is lib.sh's nm_guard_armed: guard.ts names this boot. No `disabled` alone also
    // reads that way on a boot whose counter could not be written, which injected nothing.
    const ar = await exec('b=$(/system/bin/cat /proc/sys/kernel/random/boot_id 2>/dev/null); ' +
      '[ -z "$b" ] || [ "$(/system/bin/cat /data/adb/nomount/guard.ts 2>/dev/null)" = "$b" ] ' +
      "&& echo 1 || echo 0", READ);
    // probation holds the boot_id of the boot that re-armed it.
    const pr = await exec('b=$(/system/bin/cat /proc/sys/kernel/random/boot_id 2>/dev/null); ' +
      "N=/data/adb/nomount; p=$(/system/bin/cat $N/probation 2>/dev/null); " +
      'echo "$([ -e $N/probation ] && echo 1 || echo 0)' +
      '$([ -n "$b" ] && [ "$p" = "$b" ] && echo 1 || echo 0)"', READ);
    const pf = pr.errno === 0 ? pr.stdout.trim() : "00";
    const onProbation = pf[0] === "1", rearmedNow = pf[1] === "1";
    $("greboot").classList.add("u-hide");
    $("gbootlog").classList.add("u-hide");
    $("gpause").classList.add("u-hide");
    $("gresume").classList.add("u-hide");
    $("gfix").classList.add("u-hide");
    if (dr.errno !== 0) {
      $("gchip").textContent = "?";
      $("gstate").textContent = "Unknown · could not read the guard";
      $("gdot").className = "dot";
      $("rearm").classList.remove("u-hide");
      return;
    }
    const c = cr.errno === 0 ? cr.stdout.trim() : "";
    const paused = dr.stdout.trim() === "paused";
    const disabled = paused || dr.stdout.trim() === "1";
    const wasTripped = GUARD_TRIPPED, wasPaused = GUARD_PAUSED, wasNext = PAUSE_NEXT, wasRearmed = REARMED;
    PAUSE_NEXT = dr.stdout.trim() === "next";
    GUARD_PAUSED = paused;
    GUARD_TRIPPED = disabled;
    REARMED = rearmedNow && !disabled;
    paintHideLine();
    if (wasRearmed !== REARMED || wasNext !== PAUSE_NEXT) refreshRebootNotice();
    if (wasTripped !== disabled || wasPaused !== paused || wasNext !== PAUSE_NEXT || wasRearmed !== REARMED) {
      refreshStatus();
      paintModuleMetric();
      if (!CHECK_RUNNING) renderCheck(CHECK); else paintHealthLine(CHECK);
      refreshStealth();
    }
    $("gchip").textContent = "boot " + (cr.errno !== 0 ? "?" : c === "" ? "0" : c) + "/3";
    if (paused) {
      $("gstate").textContent = "Paused by you"; $("gdot").className = "dot info";
      $("rearm").classList.add("u-hide"); $("gresume").classList.remove("u-hide");
      expandCard("cardGuard");
    } else if (disabled) {
      $("gstate").textContent = "Tripped · disabled"; $("gdot").className = "dot info"; $("rearm").classList.remove("u-hide");
      expandCard("cardGuard");
      expandCard("incidentcard");
      refreshSuspects();
    } else if (PAUSE_NEXT) {
      $("gstate").textContent = "Pauses at the next reboot"; $("gdot").className = "dot info";
      $("rearm").classList.add("u-hide"); $("gresume").classList.remove("u-hide"); $("greboot").classList.remove("u-hide");
      expandCard("cardGuard");
    } else if (rearmedNow) {
      $("gstate").textContent = "Re-armed · reboot to finish"; $("gdot").className = "dot info";
      $("rearm").classList.add("u-hide"); $("greboot").classList.remove("u-hide");
    } else if (ar.errno !== 0) {
      $("gstate").textContent = "Unknown · could not read the guard"; $("gdot").className = "dot";
      $("rearm").classList.add("u-hide");
    } else if (ar.stdout.trim() !== "1") {
      $("gstate").textContent = "Not armed this boot · boot.log says why"; $("gdot").className = "dot";
      $("rearm").classList.add("u-hide"); $("gbootlog").classList.remove("u-hide");
    } else if (onProbation) {
      $("gstate").textContent = "Armed · on probation, one failed boot parks it";
      $("gdot").className = "dot ok"; $("rearm").classList.add("u-hide"); $("gpause").classList.remove("u-hide");
    } else {
      $("gstate").textContent = "Armed"; $("gdot").className = "dot ok"; $("rearm").classList.add("u-hide");
      $("gpause").classList.remove("u-hide");
    }
  }
