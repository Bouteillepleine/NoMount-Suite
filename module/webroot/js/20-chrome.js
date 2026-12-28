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
  function showTab(name, btn) {
    const was = document.querySelector(".tab.on");
    if (was) TAB_Y[was.id] = window.scrollY;
    document.querySelectorAll(".tab").forEach(function (t) { t.classList.remove("on"); });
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
      else showTab("status", $("nb-status"));
    }
    syncBack();
  });
  document.addEventListener("click", syncBack);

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
    // Android's back gesture starts at the edges.
    _swipe = ev.touches.length === 1 && t.clientX >= SWIPE_EDGE && t.clientX <= window.innerWidth - SWIPE_EDGE &&
      !textSelected() && !swipeBlocked(ev.target) ? { x: t.clientX, y: t.clientY, el: ev.target } : null;
  }, { passive: true });
  // Scrolling, wherever it ends, is not a swipe.
  document.addEventListener("touchmove", function (ev) {
    if (!_swipe) return;
    const dy = Math.abs(ev.touches[0].clientY - _swipe.y);
    if (dy > 30 && dy > Math.abs(ev.touches[0].clientX - _swipe.x)) _swipe = null;
  }, { passive: true });
  document.addEventListener("touchcancel", function () { _swipe = null; }, { passive: true });
  document.addEventListener("touchend", function (ev) {
    const s = _swipe, t = ev.changedTouches[0];
    _swipe = null;
    if (!s) return;
    const dx = t.clientX - s.x, dy = t.clientY - s.y;
    if (Math.abs(dx) < SWIPE_MIN || Math.abs(dx) < 2 * Math.abs(dy) || textSelected() || !$("confirm").hidden) return;
    const all = [...document.querySelectorAll(".navb")];
    const at = all.findIndex(function (b) { return b.classList.contains("on"); });
    const to = at < 0 ? null : all[at + (dx < 0 ? 1 : -1)];
    _swiped = s.el;
    if (to) showTab(to.getAttribute("data-arg"), to);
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
