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
  window.addEventListener("resize", function () {
    movePill(false);
    // Turned while it slides, the row would stop between two tabs.
    const on = document.querySelector(".tab.on");
    if (on && !(_pull && _pull.held)) $("pager").scrollTo({ left: on.offsetLeft, behavior: "instant" });
  });

  // The tabs lie side by side in a row that the phone scrolls itself, as it does a list: moved
  // from here they stuttered under the finger.
  function tabOn(name, btn) {
    document.querySelectorAll(".tab").forEach(function (t) { t.classList.toggle("on", t.id === "tab-" + name); });
    document.querySelectorAll(".navb").forEach(function (b) {
      b.classList.toggle("on", b === btn);
      b.setAttribute("aria-selected", b === btn ? "true" : "false");
      b.setAttribute("tabindex", b === btn ? "0" : "-1");
    });
    if (btn) movePill(true);
    try { sessionStorage.setItem("nm_tab", name); } catch (e) {}
  }
  // The tabs beside it are drawn too, but only the one in view takes focus and is read out.
  function tabRest() {
    document.querySelectorAll(".tab").forEach(function (t) { t.inert = !t.classList.contains("on"); });
    syncBack();
  }
  function showTab(name, btn, slide) {
    const pane = $("tab-" + name), same = pane.classList.contains("on");
    const still = !slide || !window.matchMedia || window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    _pull = null;
    clearTimeout(_still);
    edgeAt(0);
    tabOn(name, btn);
    tabRest();
    // The tab in view again goes to its top; another opens where it was left.
    if (same) pane.scrollTo({ top: 0, behavior: still ? "instant" : "smooth" });
    $("pager").scrollTo({ left: pane.offsetLeft, behavior: still ? "instant" : "smooth" });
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
      else showTab("status", $("nb-status"), true);
    }
    syncBack();
  });
  document.addEventListener("click", syncBack);

  // While a finger moves the row, the tab most in view is the one lit in the bar.
  let _pull = null, _still = 0;
  function pagerMoved() {
    const row = $("pager"), at = row.scrollLeft / row.clientWidth, near = Math.round(at);
    if (_pull) {
      tabNear(near);
      if (_pull.held) edgeAt(at - _pull.from, _pull.y);
    }
    clearTimeout(_still);
    _still = setTimeout(function () {
      if (Math.abs(at - near) > .02) return;
      if (_pull && !_pull.held) _pull = null;
      tabNear(near);
      tabRest();
    }, 120);
  }
  function tabNear(i) {
    const nb = document.querySelectorAll(".navb")[i];
    if (nb && !nb.classList.contains("on")) tabOn(nb.getAttribute("data-arg"), nb);
  }
  // The arrow at the edge a swipe comes from, as Back has: out in full once letting go opens the tab.
  let _edge = 1, _edgeY = 0;
  function edgeAt(part, y) {
    const e = $("edge"), on = Math.abs(part) > .02;
    if (on) { _edge = part > 0 ? -1 : 1; _edgeY = Math.min(Math.max(y, 85), window.innerHeight - 85); }
    e.classList.toggle("on", on);
    e.style.transform = "translate(" + (_edge < 0 ? window.innerWidth : 0) + "px, " + _edgeY + "px) scaleX(" +
      _edge * (on ? .25 + .75 * Math.min(1, Math.abs(part) * 2) : .01) + ")";
  }
  $("pager").addEventListener("scroll", pagerMoved, { passive: true });
  $("pager").addEventListener("touchstart", function (ev) {
    const row = $("pager");
    _pull = { held: true, y: ev.touches[0].clientY, from: Math.round(row.scrollLeft / row.clientWidth) };
  }, { passive: true });
  ["touchend", "touchcancel"].forEach(function (k) {
    $("pager").addEventListener(k, function (ev) {
      if (_pull && !(ev.touches && ev.touches.length)) _pull.held = false;
      edgeAt(0);
    }, { passive: true });
  });
  // Every tab starts with the same notices.
  if (window.MutationObserver) {
    new MutationObserver(function () {
      const all = $("notices").innerHTML.replace(/ id="/g, ' data-of="');
      document.querySelectorAll(".notices:not(#notices)").forEach(function (n) { n.innerHTML = all; });
    }).observe($("notices"), { subtree: true, childList: true, characterData: true, attributes: true });
  }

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
    const inc = !!(el && el.closest && el.closest("#incwarn, [data-of=incwarn]"));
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
