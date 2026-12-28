  "use strict";

  function toggleCard(h) {
    const card = h.closest(".card");
    const on = card.classList.toggle("collapsed");
    h.classList.toggle("open", !on);
    setExp(h);
    if (card.id) { try { localStorage.setItem("nmcol:" + card.id, on ? "1" : "0"); } catch (e) {} }
  }
  function applyCardState() {
    document.querySelectorAll(".card[id]").forEach(card => {
      let v = null;
      try { v = localStorage.getItem("nmcol:" + card.id); } catch (e) {}
      const collapsed = v === null ? card.classList.contains("collapsed") : v === "1";
      card.classList.toggle("collapsed", collapsed);
      const h = card.querySelector(".card-h");
      if (h) { h.classList.toggle("open", !collapsed); setExp(h); }
    });
  }

  function refreshFailed(e) {
    const ic = document.querySelector("#refreshBtn svg");
    if (ic) ic.classList.remove("spin");
    toast("Something went wrong reading the device. Press refresh to try again. " +
          ((e && e.message) || e), "bad");
  }
  let REFRESH_RUNNING = null;
  let REFRESH_AGAIN = false;
  async function refreshAll(btn) {
    const ic = btn && btn.querySelector("svg");
    if (ic) ic.classList.add("spin");
    if (REFRESH_RUNNING) REFRESH_AGAIN = true;
    else REFRESH_RUNNING = refreshLoop();
    try {
      await REFRESH_RUNNING;
    } finally {
      if (ic) ic.classList.remove("spin");
    }
  }
  async function refreshLoop() {
    try {
      do {
        REFRESH_AGAIN = false;
        await refreshPass();
      } while (REFRESH_AGAIN);
    } finally {
      REFRESH_RUNNING = null;
      REFRESH_AGAIN = false;
    }
  }
  // This page's own `nm v` failing says only that THIS page could not ask: refreshStatus
  // tells an absent engine from a denied socket, so the header waits for it.
  // A new report repaints it too: that is where the engine's source comes from.
  let VERSIONS = null;
  function paintVersions() {
    if (!VERSIONS) return;
    const { ev, pv, staged, suiteId, prof } = VERSIONS;
    const eng = ev ? "engine v" + ev.proto
      : ENGINE_STATE === "absent" ? "engine offline"
      : ENGINE_STATE === "live" || ENGINE_STATE === "refused" ? "engine version unreadable"
      : ENGINE_STATE === null ? "engine ..." : "engine unreachable from this page";
    const builtin = !!ev && ENGINE_SRC === "builtin";
    const src = builtin ? " · in kernel" : ev && ENGINE_SRC === "module" ? " · as module" : "";
    const engFull = (ev && ev.build ? eng + " (" + ev.build + ")" : eng) + src;
    // The build, not just the protocol: v1.3.217 made it the thing that tells kernels apart.
    $("hdreng").textContent = (ev && ev.build ? eng + " · " + ev.build : eng) + src;
    const he = $("hdreng"), tip = builtin
      ? "The Suite uses the engine in your kernel. No need to reinstall it for this kernel." : "";
    he.classList.toggle("tip", !!tip);
    if (tip) { he.title = tip; he.tabIndex = 0; he.setAttribute("role", "button"); }
    else ["title", "tabindex", "role"].forEach(function (a) { he.removeAttribute(a); });
    $("ver").title = staged
      ? pv + " is installed but not live yet: its files are in modules_update and swap in on the next reboot. This page, and everything it reports, is still " + SUITE_VERSION + "."
      : "Suite " + SUITE_VERSION + " · " + engFull + ". Two independent numbers: the engine runs in the kernel, the Suite is this module.";
    const foot = "Suite " + suiteId + prof + " · " + engFull +
      (staged ? " · " + pv + " staged, reboot to activate" : "");
    document.querySelectorAll(".footver").forEach(function (f) { f.textContent = foot; });
  }
  async function refreshPass() {
    RULES = null;
    PLAN_BY_MODULE = null;
    STEALTH_PROBE = null;
    forgetAbsorbScan();
    // A pending update lives in modules_update and swaps in on the next reboot; its presence IS
    // the signal, including a same-version reinstall carrying new code. This used to read the
    // LIVE module.prop, whose version package.sh stamps from the same value as SUITE_VERSION,
    // so the two could never differ and the indicator was permanently off.
    const [ev, pr] = await Promise.all([engineVersion(), exec(
      "/system/bin/sed -n 's/^version=//p' /data/adb/modules_update/meta-nomount/module.prop 2>/dev/null", READ
    ), loadCheckCache()]);
    const pv = pr.stdout.trim();
    const staged = !!pv;
    $("ver").textContent = SUITE_VERSION;
    $("vstage").hidden = !staged;
    const suiteId = SUITE_VERSION + (SUITE_COMMIT && SUITE_COMMIT !== "dev" ? " (" + SUITE_COMMIT + ")" : "");
    const prof = (SUITE_PROFILE && SUITE_PROFILE !== "release") ? " · " + SUITE_PROFILE + " build" : "";
    VERSIONS = { ev: ev, pv: pv, staged: staged, suiteId: suiteId, prof: prof };
    paintVersions();
    // nm() asks for this first: known now, no other tab's command gets in front.
    await bin();
    const reads = {
      status: [refreshStatus, refreshStealth],
      hiding: [refreshBlocked, refreshIsolated, refreshKsuSource,
               $("wobody").classList.contains("u-hide") ? woChipOnly : refreshWhiteouts,
               $("pubbody").classList.contains("u-hide") ? pubChipOnly : refreshPublic],
      rules: [refreshModules, refreshFiles, refreshRuleSummary, refreshAbsorb],
      diag: [refreshDevice, refreshGuard, refreshIncident, refreshReports],
    };
    // Commands run in the order asked, so the tab in view goes first.
    const cur = (document.querySelector(".tab.on") || {}).id;
    const order = Object.keys(reads).sort(function (a, b) { return (cur === "tab-" + b) - (cur === "tab-" + a); });
    await Promise.all(order.flatMap(function (t) { return reads[t].map(function (f) { return f(); }); }));
    await refreshRebootNotice();
    if (!ev) paintVersions();
    if (rulesShown) loadRules();
    loadPkgList();
  }

  const ACTIONS = {
    showTab: (el, ev, arg) => showTab(arg, el, true),
    chooseApps: () => {
      showTab("hiding", $("nb-hiding"));
      expandCard("cardPerUID");
      const f = $("uid");
      if (f) f.focus();
    },
    setIsolated: (el, ev, arg) => setIsolated(arg),
    setKsuSource: (el, ev, arg) => setKsuSource(arg),
    uidOp: (el, ev, arg) => uidOp(arg, el),
    ksuAddGap: (el) => ksuAddGap(el),
    navKey: (el, ev) => navKey(el, ev),
    toggleTheme: () => toggleTheme(),
    setNav: (el, ev, arg) => setNav(arg),
    setLang: (el, ev, arg) => setLang(arg),
    openDetail: (el) => openDetail(el),
    toggleCard: (el) => toggleCard(el),
    toggleWhiteouts: (el) => toggleWhiteouts(el),
    toggleRules: (el) => toggleRules(el),
    toggleRuleGroup: (el) => toggleRuleGroup(el),
    toggleModules: (el) => toggleModules(el),
    toggleFileView: (el) => toggleFileView(el),
    usToggle: (el) => usToggle(el),
    usApply: (el) => usApply(el),
    pkgPick: (el, ev) => pkgPick(el, ev),
    pkgGo: () => hidePicks($("uidHide")),
    uidScan: (el) => uidScan(el),
    woScan: (el) => woScan(el),
    woAdd: (el) => woAdd(el),
    togglePublic: (el) => togglePublic(el),
    pubAdd: (el) => pubAdd(el),
    pubDel: (el) => pubDel(el),
    setModule: (el, ev, arg) => setModule(el, arg),
    setTakeover: (el, ev, arg) => setTakeover(el, arg),
    runFix: (el, ev, arg) => runFix(el, ev, arg),
    acceptRow: (el, ev, arg) => acceptRow(el, arg),
    unacceptRow: (el, ev, arg) => acceptRow(el, arg, true),
    abScan: (el) => abScan(el),
    abAbsorb: (el) => abAbsorb(el),
    addGlobs: (el) => addGlobs(el),
    runCheck: (el) => runCheck(el),
    runVerify: (el) => runVerify(el),
    runSnapshot: (el) => runSnapshot(el),
    runExport: (el) => runExport(el),
    backupSettings: (el) => backupSettings(el),
    restoreList: (el) => restoreList(el),
    restorePick: (el, ev, arg) => restorePick(el, arg),
    restoreApply: (el) => restoreApply(el),
    restoreCancel: () => { restoreClose(); },
    copyBackup: (el) => copyBackup(el),
    deleteCopy: (el, ev, arg) => deleteCopy(el, arg),
    copyReport: (el) => copyReport(el),
    reportProblem: (el) => reportProblem(el),
    openIssue: (el) => openIssue(el),
    deleteReport: (el, ev, arg) => deleteReport(el, arg),
    reloadRules: (el) => reloadRules(el),
    clearRules: (el) => clearRules(el),
    clearIncident: (el) => clearIncident(el),
    copyIncident: (el) => copyIncident(el),
    rearm: (el) => rearm(el),
    turnOff: (el, ev, arg) => turnOff(el, arg),
    pauseSuite: (el) => pauseSuite(el),
    resumeSuite: (el) => resumeSuite(el),
    rebootDevice: (el) => rebootDevice(el),
    showBootLog: (el) => showBootLog(el),
    copyBootLog: (el) => copyBootLog(el),
    renderFilesFull: () => renderFilesFull(),
    filterRules: () => filterRules(),
    pkgFilter: () => pkgFilter(),
    pkgType: () => pkgType(),
    pkgBlur: () => pkgBlur(),
    pkgKey: (el, ev) => pkgKey(ev),
    refreshAllSafe: (el) => { refreshAll(el).catch(refreshFailed); },
    clearRuleFilter: () => {
      // By file hides #rulefilter and shows #vfsfilter, but keeps this button.
      const f = $(_fileView ? "vfsfilter" : "rulefilter");
      if (f) f.value = "";
      if (_fileView) renderFilesFull(); else filterRules();
    },
    activateOnEnter: (el, ev) => {
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); el.click(); }
    },
  };

  function _delegate(attr) {
    return (ev) => {
      const t = ev.target;
      const src = t && t.closest ? t.closest("[" + attr + "]") : null;
      if (!src) return;
      const fn = ACTIONS[src.getAttribute(attr)];
      if (!fn) return;
      const to = src.getAttribute("data-target");
      fn(to ? ($(to) || src) : src, ev, src.getAttribute("data-arg"));
    };
  }

  document.addEventListener("click", _delegate("data-act"));
  // Touch has no hover: a tap shows what a tooltip-only explanation says. Enter does the same.
  const TIP_SEL = ".tag[title], .files.status[title], .tip[title]";
  document.addEventListener("click", function (ev) {
    const el = ev.target && ev.target.closest ? ev.target.closest(TIP_SEL) : null;
    if (el && !el.closest("button")) toast(el.getAttribute("title"), "");
  });
  document.addEventListener("keydown", function (ev) {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    const el = ev.target && ev.target.matches && ev.target.matches(TIP_SEL) ? ev.target : null;
    if (!el) return;
    ev.preventDefault();
    toast(el.getAttribute("title"), "");
  });
  document.addEventListener("mousedown", _delegate("data-act-down"));
  document.addEventListener("input", _delegate("data-act-input"));
  document.addEventListener("keydown", _delegate("data-act-key"));
  document.addEventListener("focusin", _delegate("data-act-focus"));
  document.addEventListener("focusout", _delegate("data-act-blur"));

  (function restoreTab() {
    let t = null;
    try { t = sessionStorage.getItem("nm_tab"); } catch (e) {}
    if (t && document.getElementById("tab-" + t)) showTab(t, document.getElementById("nb-" + t));
    tabRest();
  })();
  syncNavSeg();
  movePill(false);
  window.addEventListener("load", function () { movePill(false); });

  applyCardState();
  refreshAll().then(autoCheck).catch(refreshFailed);
