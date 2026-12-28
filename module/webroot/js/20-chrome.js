  "use strict";

  function applyTheme(t) {
    document.documentElement.setAttribute("data-theme", t);
    try { localStorage.setItem("nm_theme", t); } catch (e) {}
  }
  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
    applyTheme(cur === "light" ? "dark" : "light");
  }
  (function initTheme() {
    let t = null;
    try { t = localStorage.getItem("nm_theme"); } catch (e) {}
    if (t !== "light" && t !== "dark") {
      t = (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) ? "light" : "dark";
    }
    document.documentElement.setAttribute("data-theme", t);
  })();
  // Same IIFE position as the theme, and for the same reason: set before the first
  // paint or the bar renders as a capsule and then jumps to a dock.
  const NAV_STYLES = ["dock", "capsule", "compact"];
  function navName(v) { return NAV_STYLES.indexOf(v) >= 0 ? v : "dock"; }
  (function initNav() {
    let v = null;
    try { v = localStorage.getItem("nm_nav"); } catch (e) {}
    document.documentElement.setAttribute("data-nav", navName(v));
  })();

  function navStyle() {
    return navName(document.documentElement.getAttribute("data-nav"));
  }
  function syncNavSeg() {
    const seg = document.getElementById("navSeg");
    if (!seg) return;
    const cur = navStyle();
    seg.querySelectorAll(".seg-b").forEach(function (b) {
      const on = b.getAttribute("data-v") === cur;
      b.classList.toggle("on", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
  }
  function setNav(v) {
    const nav = navName(v);
    document.documentElement.setAttribute("data-nav", nav);
    try { localStorage.setItem("nm_nav", nav); } catch (e) {}
    syncNavSeg();
    movePill(false);
  }

  function movePill(animate) {
    const pill = document.getElementById("navpill");
    const btn = document.querySelector(".navb.on");
    if (!pill || !btn) return;
    if (navStyle() !== "capsule") { pill.style.opacity = "0"; return; }
    if (animate === false) pill.classList.add("noanim");
    pill.style.width = btn.offsetWidth + "px";
    pill.style.height = btn.offsetHeight + "px";
    pill.style.transform = "translateX(" + btn.offsetLeft + "px)";
    pill.style.opacity = "1";
    if (animate === false) {
      requestAnimationFrame(function () {
        requestAnimationFrame(function () { pill.classList.remove("noanim"); });
      });
    }
  }
  window.addEventListener("resize", function () { movePill(false); });

  const TAB_Y = {};
  function showTab(name, btn, inWin) {
    if (_win && inWin !== true) winDone();
    const was = document.querySelector(".tab.on");
    if (was) TAB_Y[was.id] = window.scrollY;
    document.querySelectorAll(".tab").forEach(function (t) { t.classList.remove("on", "swiped"); });
    var pane = document.getElementById("tab-" + name);
    if (pane) pane.classList.add("on");
    document.querySelectorAll(".navb").forEach(function (b) {
      b.classList.remove("on"); b.setAttribute("aria-selected", "false"); b.setAttribute("tabindex", "-1");
    });
    if (btn) { btn.classList.add("on"); btn.setAttribute("aria-selected", "true"); btn.setAttribute("tabindex", "0"); }
    var pill = document.getElementById("navpill");
    if (!btn) {
      if (pill) pill.style.opacity = "0";
    } else {
      movePill(true);
    }
    // Only panes that have a nav button are worth restoring. Diagnostics is a detail view opened
    // from the health line, so remembering it left the next visit on a pane with nothing lit in
    // the nav and no obvious way back.
    try {
      if (document.getElementById("nb-" + name)) sessionStorage.setItem("nm_tab", name);
    } catch (e) {}
    // The tab in view again goes to its top; another opens where it was left.
    const same = !!was && was === pane;
    window.scrollTo({ top: same || !pane ? 0 : TAB_Y[pane.id] || 0, behavior: same ? "smooth" : "instant" });
    syncBack();
  }

  // Back closes an open pop-up or list, then goes to Status, then leaves. Root managers step back
  // in the page's history before they close it, so it gets one entry for each of those steps.
  let BACK_AT = (window.history && history.state && history.state.nm) || 0;
  let _backOwn = false, _backT = 0;
  function overOpen() { return !$("confirm").hidden || $("pkgdd").classList.contains("show"); }
  function syncBack() {
    clearTimeout(_backT);
    _backT = setTimeout(function () {
      // An entry made before the first tap would be skipped by the browser.
      if (!window.history || _backOwn || (navigator.userActivation && !navigator.userActivation.hasBeenActive)) return;
      const tab = document.querySelector(".tab.on");
      const want = (tab && tab.id !== "tab-status" ? 1 : 0) + (overOpen() ? 1 : 0);
      while (BACK_AT < want) history.pushState({ nm: ++BACK_AT }, "");
      if (BACK_AT > want) { _backOwn = true; history.go(want - BACK_AT); }
    }, 0);
  }
  window.addEventListener("popstate", function (ev) {
    const to = (ev.state && ev.state.nm) || 0, back = !_backOwn && to < BACK_AT;
    _backOwn = false;
    BACK_AT = to;
    if (back) {
      if (_cfClose) _cfClose(false);
      else if (overOpen()) { pkgHide(); $("uid").blur(); }
      else winBack();
    }
    syncBack();
  });
  document.addEventListener("click", syncBack);

  // Under a swipe the tab shrinks into a small window that follows the finger, and the next one
  // comes in beside it, as Android's back gesture does with a screen. The tab on show stays in
  // the page's flow and the other is fixed over it, each cut to the part on screen.
  const WIN_SCALE = 0.9, WIN_GAP = 12, WIN_ROUND = 28, WIN_SLOP = 12, WIN_MS = 260;
  let _win = null;
  function winCut(pane, top, w) {
    const from = Math.max(w.head - top, 0), till = w.vh - top;
    pane.style.minHeight = till + "px";
    pane.style.setProperty("--wt", from + "px");
    pane.style.transformOrigin = "50% " + (from + till - w.bar) / 2 + "px";
    pane._cut = [from, Math.max(pane.offsetHeight - till, 0), w.bar];
    pane._under = null;
  }
  function winFix(pane, top, w) {
    pane.style.position = "fixed";
    pane.style.top = top + "px"; pane.style.left = w.left + "px"; pane.style.width = w.width + "px";
  }
  // k runs from 0, the tab as it is, to 1, the window.
  function winAt(pane, x, k) {
    const under = pane._cut[1] + pane._cut[2] * k;
    const to = { transform: "translateX(" + x + "px) scale(" + (1 - (1 - WIN_SCALE) * k) + ")",
      clipPath: "inset(" + pane._cut[0] + "px -16px " + under + "px round " + WIN_ROUND * k + "px)" };
    pane.style.transform = to.transform; pane.style.clipPath = to.clipPath;
    if (pane._under !== under) pane.style.setProperty("--wb", (pane._under = under) + "px");
    return to;
  }
  function winClear(pane) {
    if (!pane) return;
    pane.classList.remove("win", "go");
    pane.classList.add("swiped");
    pane.removeAttribute("style");
  }
  // The tab a swipe in this direction opens, 1 for the next.
  function tabBeside(dir) {
    const all = [...document.querySelectorAll(".navb")];
    const at = all.findIndex(function (b) { return b.classList.contains("on"); });
    return at < 0 ? null : all[at + dir] || null;
  }
  function winNext(dir, nb) {
    const w = _win;
    if (w.to) winClear(w.to);
    w.dir = dir; w.nb = nb;
    w.to = nb && $("tab-" + nb.getAttribute("data-arg"));
    if (!w.to) return;
    const top = w.start - (TAB_Y[w.to.id] || 0);
    w.to.classList.add("win");
    winFix(w.to, top, w);
    winCut(w.to, top, w);
  }
  function winOpen(dir, nb) {
    if (_win) winDone();
    const pane = document.querySelector(".tab.on");
    if (!pane || !window.matchMedia || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return false;
    const r = pane.getBoundingClientRect();
    const vh = window.innerHeight, nav = document.querySelector(".nav").getBoundingClientRect();
    _win = { pane: pane, top: r.top, left: r.left, width: r.width, start: r.top + window.scrollY, vh: vh, full: window.innerWidth,
      head: Math.max(0, document.querySelector("header").getBoundingClientRect().bottom), bar: Math.max(0, vh - nav.top + 8) };
    document.documentElement.classList.add("swiping");
    pane.classList.add("win");
    winCut(pane, r.top, _win);
    winNext(dir, nb);
    return true;
  }
  function winMove(dx) {
    const w = _win, k = Math.min(1, Math.abs(dx) / 100), x = w.to ? dx : dx / 5;
    const beside = w.dir * (w.full * (1 - (1 - WIN_SCALE) * k) + WIN_GAP);
    return [winAt(w.pane, x, k), w.to && winAt(w.to, x + beside, k)];
  }
  function winEnd(open, by) {
    const w = _win, away = w.full + WIN_GAP;
    w.going = true;
    if (open) {
      showTab(w.nb.getAttribute("data-arg"), w.nb, true);
      winFix(w.pane, w.top, w);
      w.to.style.position = w.to.style.top = w.to.style.left = w.to.style.width = "";
      // Only now is the page as long as this tab.
      window.scrollTo({ top: TAB_Y[w.to.id] || 0, behavior: "instant" });
      const head = document.querySelector("header");
      if (!w.head && head.animate) head.animate([{ opacity: 0 }, { opacity: 1 }], WIN_MS);
    }
    const both = [w.pane, w.to].filter(Boolean);
    if (!by) both.forEach(function (p) { void p.offsetWidth; p.classList.add("go"); });
    const last = [winAt(w.pane, open ? -w.dir * away : 0, 0), w.to && winAt(w.to, open ? 0 : w.dir * away, 0)];
    w.runs = !by ? [] : both.map(function (p, i) { return p.animate([by[0][i], by[1][i], last[i]], { duration: WIN_MS + 80, easing: "ease-out" }); });
    document.documentElement.classList.remove("swiping");
    w.timer = setTimeout(winDone, WIN_MS + (by ? 80 : 20));
  }
  function winDone() {
    const w = _win;
    if (!w) return;
    clearTimeout(w.timer);
    (w.runs || []).forEach(function (a) { a.cancel(); });
    _win = null;
    winClear(w.pane); winClear(w.to);
    document.documentElement.classList.remove("swiping");
  }
  // Back leaves the same way, to the right.
  function winBack() {
    const nb = $("nb-status");
    if (!nb || !document.body.animate || !winOpen(-1, nb)) { showTab("status", nb); return; }
    winEnd(true, [winMove(0), winMove(_win.full / 5)]);
  }

  // A swipe to the left opens the next tab, to the right the previous one.
  const SWIPE_MIN = 60, SWIPE_EDGE = 30;
  let _swipe = null, _swiped = null;
  function swipeBlocked(el) {
    if (!el || !el.closest || el.closest("input, select, textarea, .pkgdd, .nav")) return true;
    if (!$("confirm").hidden || $("pkgdd").classList.contains("show")) return true;
    for (let e = el; e && e !== document.body; e = e.parentElement) {
      if (e.scrollWidth > e.clientWidth && /auto|scroll/.test(getComputedStyle(e).overflowX)) return true;
    }
    return false;
  }
  function textSelected() { const s = window.getSelection(); return !!s && !s.isCollapsed; }
  document.addEventListener("touchstart", function (ev) {
    const t = ev.touches[0];
    _swiped = null;
    if (_win) winDone();
    // Android's back gesture starts at the edges.
    _swipe = ev.touches.length === 1 && t.clientX >= SWIPE_EDGE && t.clientX <= window.innerWidth - SWIPE_EDGE &&
      !textSelected() && !swipeBlocked(ev.target) ? { x: t.clientX, y: t.clientY, el: ev.target } : null;
  }, { passive: true });
  // Scrolling, wherever it ends, is not a swipe.
  document.addEventListener("touchmove", function (ev) {
    if (!_swipe) return;
    const dx = ev.touches[0].clientX - _swipe.x, dy = Math.abs(ev.touches[0].clientY - _swipe.y);
    if (dy > 30 && dy > Math.abs(dx)) { _swipe = null; if (_win) winEnd(false); return; }
    const far = Math.abs(dx) - WIN_SLOP, dir = dx < 0 ? 1 : -1;
    if (!_win && (far < 0 || Math.abs(dx) < 2 * dy || textSelected() || !winOpen(dir, tabBeside(dir)))) return;
    if (_win.dir !== dir) winNext(dir, tabBeside(dir));
    winMove(-dir * Math.max(far, 0));
  }, { passive: true });
  document.addEventListener("touchcancel", function () { _swipe = null; if (_win && !_win.going) winEnd(false); }, { passive: true });
  document.addEventListener("touchend", function (ev) {
    const s = _swipe, t = ev.changedTouches[0];
    _swipe = null;
    if (!s) return;
    const dx = t.clientX - s.x, dy = t.clientY - s.y;
    if (_win) _swiped = s.el;
    if (Math.abs(dx) < SWIPE_MIN || Math.abs(dx) < 2 * Math.abs(dy) || textSelected() || !$("confirm").hidden) {
      if (_win) winEnd(false);
      return;
    }
    const to = tabBeside(dx < 0 ? 1 : -1);
    _swiped = s.el;
    if (_win) winEnd(!!to && _win.nb === to);
    else if (to) showTab(to.getAttribute("data-arg"), to);
  }, { passive: true });
  // The button a swipe started on is not pressed by it.
  document.addEventListener("click", function (ev) {
    const el = _swiped;
    _swiped = null;
    if (el && ev.isTrusted && el.contains(ev.target)) { ev.preventDefault(); ev.stopImmediatePropagation(); }
  }, true);
  // Arrow keys move between tabs, as a tablist does; Home and End jump to the ends.
  function navKey(el, ev) {
    const all = Array.prototype.slice.call(document.querySelectorAll(".navb"));
    const i = all.indexOf(el);
    if (i < 0) return;
    const to = ev.key === "ArrowRight" ? (i + 1) % all.length
      : ev.key === "ArrowLeft" ? (i - 1 + all.length) % all.length
      : ev.key === "Home" ? 0 : ev.key === "End" ? all.length - 1 : -1;
    if (to < 0) return;
    ev.preventDefault();
    showTab(all[to].getAttribute("data-arg"), all[to]);
    all[to].focus();
  }

  function openDetail(el) {
    showTab("diag", document.getElementById("nb-diag"));
    // From the incident banner: open the record it is about, not just the tab.
    const inc = !!(el && el.closest && el.closest("#incwarn"));
    const card = $(inc ? "incidentcard" : "cardChecks");
    expandCard(card.id);
    setTimeout(function () { card.scrollIntoView({ behavior: "smooth" }); }, 150);
    if (inc) return;
    if (!CHECK && !CHECK_RUNNING) runCheck(null);
  }

  let _rulesRaw = "";
  var _ruleGroup = false;
  function _ruleModule(line) {
    const m = line.match(/\/data\/adb\/modules(?:_update)?\/([^/ ]+)/);
    return m ? m[1] : "(other)";
  }
  function toggleRuleGroup(btn) {
    _ruleGroup = !_ruleGroup;
    btn.textContent = _ruleGroup ? "Flat list" : "Group by module";
    btn.classList.toggle("primary", _ruleGroup);
    filterRules();
  }
  function filterRules() {
    const q = ($("rulefilter").value || "").trim().toLowerCase();
    const lines = _rulesRaw.split("\n").filter(Boolean);
    const keep = q ? lines.filter(function (l) { return l.toLowerCase().indexOf(q) !== -1; }) : lines;
    if (!keep.length) {
      $("ruleslist").textContent = "(no match)";
    } else if (_ruleGroup) {
      const groups = {};
      keep.forEach(function (l) { (groups[_ruleModule(l)] = groups[_ruleModule(l)] || []).push(l); });
      const names = Object.keys(groups).sort();
      $("ruleslist").textContent = names.map(function (n) {
        return "── " + n + " (" + groups[n].length + ") ──\n" + groups[n].join("\n");
      }).join("\n\n");
    } else {
      $("ruleslist").textContent = keep.join("\n");
    }
    $("rulecount").classList.remove("u-hide");
    const vd = lines.filter(function (l) { return l.includes("(virtual dir)"); }).length;
    const wo = lines.filter(function (l) { return l.includes("(whiteout)"); }).length;
    $("rulecount").textContent = q
      ? keep.length + " of " + lines.length + " lines match"
      : (lines.length - vd - wo) + " rules" +
        (wo ? " · " + wo + " hidden path" + (wo === 1 ? "" : "s") : "") +
        (vd ? " · " + vd + " engine-made director" + (vd === 1 ? "y" : "ies") : "");
  }
