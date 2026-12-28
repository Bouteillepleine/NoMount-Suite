  "use strict";
  // Simplified Chinese. The page stays written in English; this rewrites what it renders, so
  // reports, clipboard text and commands stay English. Anything missing here shows in English.
  const LANGS = ["auto", "en", "zh"];
  function langPref() {
    let v = null;
    try { v = localStorage.getItem("nm_lang"); } catch (e) {}
    return LANGS.indexOf(v) >= 0 ? v : "auto";
  }
  function langActive() {
    const p = langPref();
    if (p !== "auto") return p;
    return /^zh(?!-(tw|hk|mo|hant)\b)/i.test(navigator.language || "") ? "zh" : "en";
  }
  function syncLangSeg() {
    const seg = document.getElementById("langSeg");
    if (!seg) return;
    const cur = langPref();
    seg.querySelectorAll(".seg-b").forEach(function (b) {
      const on = b.getAttribute("data-v") === cur;
      b.classList.toggle("on", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
  }
  function setLang(v) {
    const before = langActive();
    try { localStorage.setItem("nm_lang", LANGS.indexOf(v) >= 0 ? v : "auto"); } catch (e) {}
    syncLangSeg();
    if (langActive() !== before) location.reload();
  }

  const CLEAR_ZH = "你的模块在 my_* 分区之外添加的所有文件会立即消失，应用在这些位置将看到原厂 ROM；任何依赖注入文件的东西在恢复前都可能异常。my_* 规则会保留到下次开机，因为这些路径只在开机时变更。不会卸载任何东西：重新加载会恢复其余文件，已接管的挂载会在下次接管时恢复，重启即可全部恢复。";
  const ZH = {
    "Not hiding from any app yet": "尚未对任何应用隐藏",
    "· Choose apps": "· 选择应用",
    "Hide list could not be checked": "无法检查隐藏列表",
    "· staged": "· 已暂存",
    "Light / dark theme": "浅色 / 深色主题",
    "Toggle theme": "切换主题",
    "Refresh": "刷新",
    "Open this page from the KernelSU / APatch manager's WebUI to control the module.":
      "请在 KernelSU / APatch 管理器的 WebUI 中打开此页面来控制模块。",
    "Checking...": "检查中...",
    "Files served": "已提供的文件",
    "Theme overlays": "主题叠加层",
    "All good": "一切正常",
    "Needs a look": "需要查看",
    "Not running": "未运行",
    "Checking": "检查中",
    "Open Rules": "打开规则",
    "Module coverage": "模块覆盖",
    "Reload": "重新加载",
    "Removed, disabled or edited a module? Tap Reload. A newly installed one needs a reboot first.":
      "移除、停用或修改了模块？点重新加载。新安装的模块需要先重启。",
    "Clear rules": "清除规则",
    "What apps can see": "应用能看到什么",
    "Checking what apps can see...": "正在检查应用能看到什么...",
    "Apps to hide from": "要隐藏的应用",
    "Hidden apps": "已隐藏的应用",
    "App name or package, or *.duckdetector": "应用名称或包名，或 *.duckdetector",
    "Hide from app": "对应用隐藏",
    "Unhide": "取消隐藏",
    "Scan for candidates": "扫描候选应用",
    "Show candidates": "显示候选",
    "Collapse": "收起",
    "Hide from detectors": "对检测器隐藏",
    "Scan finds what is installed now; patterns keep matching what installs later.":
      "扫描只找出当前已安装的应用；通配符会继续匹配之后安装的应用。",
    "What hiding covers": "隐藏的范围",
    "Whether the hide list follows KernelSU's DenyList": "隐藏列表是否跟随 KernelSU 的 DenyList",
    "Follow": "跟随",
    "Ignore": "忽略",
    "Reading...": "读取中...",
    "Why not automatic": "为什么不是自动的",
    "Extra source; the list above still applies.": "额外来源；上面的列表仍然生效。",
    "Helper processes without an app name": "不显示所属应用的辅助进程",
    "Which helper processes hiding covers": "隐藏覆盖哪些辅助进程",
    "All": "全部",
    "Platform": "平台",
    "None": "无",
    "The trade-off": "取舍",
    "Android does not say which app they belong to, so hiding one app hides from all of them. Unhidden apps can spot that.":
      "Android 不说明它们属于哪个应用，所以隐藏一个应用就会对全部这类进程隐藏。未被隐藏的应用能察觉到这一点。",
    "Hide a ROM file from all apps": "对所有应用隐藏 ROM 文件",
    "Show a module file to all apps": "向所有应用显示模块文件",
    "Hidden paths": "隐藏路径",
    "How this works": "工作原理",
    "Re-applied every boot. Nothing installed or mounted.": "每次开机重新应用。不安装也不挂载任何东西。",
    "Hide this file": "隐藏此文件",
    "Scan this device": "扫描此设备",
    "Served content": "提供的内容",
    "Active rules": "生效的规则",
    "Filter by path or module...": "按路径或模块筛选...",
    "Group by module": "按模块分组",
    "Flat list": "平铺列表",
    "By file": "按文件",
    "By module": "按模块",
    "Clear filter": "清除筛选",
    "Filter files...": "筛选文件...",
    "Mounts and modules": "挂载与模块",
    "Other modules' mounts": "其他模块的挂载",
    "When it runs": "何时运行",
    "Hook-framework binds are never taken over.": "Hook 框架的 bind 挂载永远不会被接管。",
    "Scan": "扫描",
    "Take over": "接管",
    "Modules": "模块",
    "Diagnosis": "诊断",
    "Checks": "检查",
    "What your module set will do at the next boot, and what apps can see on this device right now.":
      "你的模块组合在下次开机时会做什么，以及应用此刻在本设备上能看到什么。",
    "Re-run": "重新运行",
    "Copy report": "复制报告",
    "Report a problem": "反馈问题",
    "Save a problem report?": "保存问题报告？",
    "One zip file is saved to Download, and nothing is sent. App names, serial numbers and account names are removed, but system apps you do not hide from can still be named. It also shows which modules you use, so read it before you post it publicly.":
      "会在 Download 中保存一个 zip 文件，不会发送任何内容。应用名称、序列号和账户名称会被移除，但你没有对其隐藏的系统应用仍可能出现。它也会显示你使用哪些模块，所以公开发布前请先查看内容。",
    "The report could not be saved": "无法保存报告",
    "In Download": "位于 Download",
    "Delete the file": "删除文件",
    "Nothing was sent. Attach the file to a bug report on GitHub, then delete it here: any app with storage access can read it.":
      "没有发送任何内容。请把该文件附到 GitHub 的问题报告中，然后在这里删除：任何有存储权限的应用都能读取它。",
    "Report deleted": "报告已删除",
    "Save": "保存",
    "Developer tools": "开发者工具",
    "What Export writes": "导出包含什么",
    "Hidden app names are omitted when sharing.": "分享时会省略被隐藏的应用名称。",
    "Save a baseline": "保存基线",
    "Compare": "比较",
    "Export": "导出",
    "Raw report": "原始报告",
    "Device and safety": "设备与安全",
    "Device": "设备",
    "Model": "型号",
    "API level": "API 级别",
    "Kernel": "内核",
    "Bootloop guard": "开机循环保护",
    "bootloop guard": "开机循环保护",
    "trips at boot #3": "第 3 次开机时触发",
    "Last incident": "上次故障",
    "Saved when the bootloop guard fired. Not live state.": "在开机循环保护触发时保存。不是当前状态。",
    "Copy incident": "复制故障记录",
    "Clear incident": "清除故障记录",
    "Appearance": "外观",
    "Bottom bar style": "底栏样式",
    "Dock": "停靠",
    "Capsule": "胶囊",
    "Compact": "紧凑",
    "Language": "语言",
    "Auto": "自动",
    "Sections": "页面",
    "Status": "状态",
    "Hiding": "隐藏",
    "Rules": "规则",
    "Cancel": "取消",
    "Continue": "继续",
    "Details": "详情",
    "OK": "确定",
    "Close": "关闭",

    "Engine unreachable": "引擎无法访问",
    "SELinux denied this page the netlink socket, so the engine could not answer. Injections may well be live. The check in Checks runs outside this page and can tell.":
      "SELinux 拒绝了此页面使用 netlink 套接字，所以引擎无法应答。注入很可能仍在生效。“检查”中的检查在此页面之外运行，可以确认。",
    "Open Checks": "打开检查",
    "Engine module not loaded": "引擎模块未加载",
    "The NoMount module did not load on this kernel, so nothing is being injected. Flash a kernel with NoMount built in, or put a nomount.ko built for this kernel at /data/adb/nomount/nomount.ko, then reboot. boot.log says which KMI was tried.":
      "NoMount 模块没有在这个内核上加载，所以没有注入任何内容。请刷入内置 NoMount 的内核，或把为此内核构建的 nomount.ko 放到 /data/adb/nomount/nomount.ko，然后重启。boot.log 会写明尝试了哪个 KMI。",
    "No kernel driver": "没有内核驱动",
    "No engine": "没有引擎",
    "Neither the kernel nor a loaded module provides the NoMount engine, so nothing is being injected. boot.log says what this boot tried.":
      "内核和已加载的模块都没有提供 NoMount 引擎，所以没有注入任何内容。boot.log 会写明本次开机尝试了什么。",
    "No answer": "没有应答",
    "The root manager did not return this page's command, so the engine's state is unknown. Press refresh to ask again.":
      "root 管理器没有返回此页面命令的结果，所以引擎状态未知。请按刷新重新获取。",
    "This kernel was not built with NoMount. Flash one that was, or the release zip, which carries the engine as a module, then reboot. Nothing is being injected. Prebuilt OnePlus kernels: github.com/Bouteillepleine/OnePlus-BakaSu_NMS/releases · source: github.com/Bouteillepleine/NoMount-Suite":
      "这个内核构建时没有包含 NoMount。请刷入包含它的内核，或刷入以模块形式附带引擎的正式版 zip，然后重启。当前没有注入任何内容。预编译的 OnePlus 内核：github.com/Bouteillepleine/OnePlus-BakaSu_NMS/releases · 源码：github.com/Bouteillepleine/NoMount-Suite",
    "Rule list incomplete": "规则列表不完整",
    "The engine's rule list was cut off mid-read (rules were changing), so its state is unknown, not missing. Press refresh to ask again.":
      "引擎的规则列表在读取中途被截断（规则正在变化），所以状态是未知，而不是缺失。请按刷新重新获取。",
    "Engine slow to answer": "引擎应答缓慢",
    "The rule list timed out, so its state is unknown. Press refresh to ask again.":
      "规则列表读取超时，所以状态未知。请按刷新重新获取。",
    "Engine too old": "引擎版本过旧",
    "The engine refused the rule-list request, so it predates this Suite. Flash a kernel built from a current NoMount ref.":
      "引擎拒绝了规则列表请求，说明它比这个 Suite 旧。请刷入用当前 NoMount 源码构建的内核。",
    "Engine refused the rule list": "引擎拒绝了规则列表请求",
    "No root manager": "没有 root 管理器",
    "This page only works inside a root manager's WebUI, which runs its commands.":
      "此页面只能在 root 管理器的 WebUI 中使用，由它来执行命令。",
    "The engine did not answer. boot.log may say why.": "引擎没有应答。boot.log 可能会说明原因。",
    "Suite not running": "Suite 未运行",
    "Disabled": "已停用",
    "The bootloop guard tripped. Re-arm it in Checks → Bootloop guard, then reboot.":
      "开机循环保护已触发。请在 检查 → 开机循环保护 中重新启用，然后重启。",
    "Active": "运行中",
    "modules injected": "模块已注入",
    "plan unreadable, so whether every planned file is served is unknown": "无法读取计划，所以不确定每个计划文件是否都已提供",
    "nothing to inject: this device's module content is served by real binds": "无需注入：此设备的模块内容由真实 bind 挂载提供",
    "nothing to inject: no module provides files": "无需注入：没有模块提供文件",
    "no rules": "没有规则",
    "see Checks": "查看检查",
    "open Checks": "打开检查",
    "Real mounts": "真实挂载",
    "Build keys": "构建密钥",
    "build keys": "构建密钥",
    "su": "su",
    "built into kernel": "内置于内核",
    "in kernel": "内核内置",
    "as module": "模块加载",
    "The Suite uses the engine in your kernel. No need to reinstall it for this kernel.": "Suite 使用内核自带的引擎，无需为此内核重新安装。",
    "Your kernel’s NoMount engine is older than this Suite": "内核中的 NoMount 引擎比此 Suite 旧",
    "Hiding still works. Flash a newer NoMount kernel to get the engine fixes.": "隐藏仍然有效。刷入更新的 NoMount 内核即可获得引擎修复。",
    "not from the kernel": "不是来自内核",
    "not measured": "未测量",
    "Not measured": "未测量",
    "n/a": "不可用",
    "The engine isn’t running": "引擎未运行",
    "nothing is being injected": "没有注入任何内容",
    "Paused by the bootloop guard": "已被开机循环保护暂停",
    "The guard parked the Suite, so there is nothing being served to look at. Re-arm it in Checks → Bootloop guard, then reboot.":
      "保护机制停用了 Suite，所以没有可查看的内容。请在 检查 → 开机循环保护 中重新启用，然后重启。",
    "Could not check what apps can see": "无法检查应用能看到什么",
    "the probe could not read this device": "探测无法读取此设备",
    "Something is mounting over the ROM": "有东西挂载在 ROM 之上",
    "Our own my_* binds are visible": "我们自己的 my_* bind 挂载可见",
    "Mounts not checked yet": "尚未检查挂载",
    "no check has read the mount table yet": "还没有检查读取过挂载表",
    "Residual tells present": "仍有残留特征",
    "these are served by a real bind, by design": "它们由真实 bind 挂载提供，属于设计如此",
    "this is served by a real bind, by design": "它由真实 bind 挂载提供，属于设计如此",
    "Fully mountless": "完全无挂载",
    "no mounts for apps to find": "没有可供应用发现的挂载",
    "just now": "刚刚",
    "now": "刚刚",
    "Unknown · could not read the guard": "未知 · 无法读取保护状态",
    "Tripped · disabled": "已触发 · 已停用",
    "Not armed this boot · boot.log says why": "本次开机未启用 · 原因见 boot.log",
    "Armed": "已启用",

    "Needs action": "需要处理",
    "Check this": "请查看",
    "Reboot to finish": "重启以完成",
    "reboot to finish": "重启以完成",
    "Info": "信息",
    "a detector can see this": "检测器能看到",
    "plan": "计划",
    "device": "设备",
    "· nothing is being injected": "· 没有注入任何内容",
    "The bootloop guard tripped": "开机循环保护已触发",
    "· the Suite disabled itself": "· Suite 已自行停用",
    "Not checked yet": "尚未检查",
    "Checking now": "正在检查",
    "checking": "检查中",
    "· re-checking…": "· 正在重新检查…",
    "before this boot": "本次开机前",
    "Not checked since the reboot": "重启后尚未检查",
    "Change": "更改",
    "What NoMount does with this module": "NoMount 如何处理此模块",
    "Serve": "提供",
    "Leave its mounts alone": "不接管它的挂载",
    "The buttons do it by hand, until the next reboot if the switch is off.": "按钮用于手动接管；开关关闭时，只持续到下次重启。",
    "Take over other modules' mounts": "接管其他模块的挂载",
    "On": "开",
    "Off": "关",
    "Turn off": "关闭",
    "Done at every boot. Change a single module under Modules.": "每次开机自动进行。单个模块可在“模块”中更改。",
    "Every module's own mounts are left alone. Apps and detectors can see them.": "不接管任何模块自己的挂载。应用和检测工具能看到它们。",
    "Stop taking over mounts?": "停止接管挂载？",
    "After a reboot, modules that mount their own files do it themselves again. Apps and detectors can see those mounts. The choice you made for each module is kept.":
      "重启后，自己挂载文件的模块会重新自行挂载。应用和检测工具能看到这些挂载。你为每个模块做的选择会保留。",
    "It has no mounts of its own now. If it makes some later, they stay, and apps and detectors can see them.":
      "它现在没有自己的挂载。如果以后有了，会保留，应用和检测工具能看到它们。",
    "It has no mounts of its own now.": "它现在没有自己的挂载。",
    "Its own mounts are always left alone: taking them over breaks its hooks.": "它自己的挂载始终不接管：接管会破坏它的钩子。",
    "A path in absorb-skip.txt already leaves its mounts alone. Only editing that file changes it.":
      "absorb-skip.txt 中的一条路径已让它的挂载不被接管。只有编辑该文件才能更改。",
    "Taking over mounts is off for all modules, so its mounts are left alone whatever you pick.":
      "已对所有模块关闭接管，所以无论怎么选，都不会接管它的挂载。",
    "Your settings leave these in place. Change that in Rules, under Mounts and modules.": "这是按你的设置保留的。可在“规则”的“挂载与模块”中更改。",
    "apps and detectors can see them": "应用和检测工具能看到它们",
    "apps and detectors can see it": "应用和检测工具能看到它",
    "Pauses at the next reboot": "下次重启后暂停",
    "pauses at the next reboot": "下次重启后暂停",
    "You paused NoMount, so nothing is served or hidden.": "你暂停了 NoMount，所以不提供也不隐藏任何内容。",
    "After the next reboot NoMount serves nothing and hides nothing, so your hidden apps lose their protection. Until then everything works as usual. You can resume here at any time.":
      "下次重启后 NoMount 不提供也不隐藏任何内容，因此你隐藏的应用会失去保护。在那之前一切照常。你可以随时在这里恢复。",
    "NoMount pauses at the next reboot. The phone restarts straight away; anything unsaved in other apps is lost.":
      "NoMount 将在下次重启后暂停。手机会立即重启；其他应用中未保存的内容会丢失。",
    "Don't serve": "不提供",
    "mounts taken over": "挂载已接管",
    "From the next reboot this module mounts its files itself, and apps can see that.": "下次重启后，此模块会自行挂载文件，应用可以看到这些挂载。",
    "This module mounts its files itself, and apps can see that.": "此模块自行挂载文件，应用可以看到这些挂载。",
    "This module mounts files itself. NoMount serves them instead, without a mount.": "此模块会自行挂载文件。NoMount 改为以无挂载方式提供它们。",
    "Leave its mounts alone?": "不接管它的挂载？",
    "The module mounts its files itself again, as it does without NoMount. Apps and detectors can see those mounts. This needs a reboot.":
      "此模块会重新自行挂载文件，就像没有 NoMount 时一样。应用和检测工具可以看到这些挂载。需要重启。",
    "Leave alone": "不接管",
    "Stop serving this module?": "停止提供此模块？",
    "NoMount serves none of its files. The module stays on and its scripts still run. If it mounts files later, they stay, and detectors can see them.":
      "NoMount 不再提供它的任何文件。模块保持启用，脚本照常运行。如果它之后挂载文件，这些挂载会保留，检测工具能看到它们。",
    "NoMount took over its mounts, but the engine holds no rule from it. Reboot to serve them again.":
      "NoMount 已接管它的挂载，但引擎中没有来自它的规则。重启即可重新提供。",
    "The files it mounts itself are served until the next reboot.": "它自己挂载的文件会继续提供到下次重启。",
    "Its own mounts are still taken over. Tap Don't serve again to leave them alone.": "它自己的挂载仍被接管。再点一次“不提供”即可不再接管。",
    "NoMount serves none of its files. The module stays on and its scripts still run, so it mounts its own files again after a reboot, and detectors can see those mounts.":
      "NoMount 不再提供它的任何文件。模块保持启用，脚本照常运行，因此重启后它会重新自行挂载文件，检测工具可以看到这些挂载。",
    "Saved · reboot to finish": "已保存 · 重启以完成",
    "Saved. Files on my_* partitions change at the next reboot": "已保存。my_* 分区上的文件在下次重启时变更",
    "Your choice is saved. The phone restarts straight away; anything unsaved in other apps is lost.":
      "你的选择已保存。手机会立即重启；其他应用中未保存的内容会丢失。",
    "Pause": "暂停",
    "Resume": "恢复",
    "Paused": "已暂停",
    "paused": "已暂停",
    "Paused by you": "由你暂停",
    "nothing is served or hidden": "不提供也不隐藏任何内容",
    "until you resume": "直到你恢复",
    "Resume it in Checks → Bootloop guard.": "请在 检查 → 开机循环保护 中恢复。",
    "Resume it in Bootloop guard below.": "请在下方的开机循环保护中恢复。",
    "Blocked. NoMount is paused. Resume it in Checks → Bootloop guard.": "已阻止。NoMount 已暂停。请在 检查 → 开机循环保护 中恢复。",
    "Pause NoMount?": "暂停 NoMount？",
    "Resumed. Nothing had stopped yet": "已恢复，期间没有停止任何内容",
    "Resumed · reboot to finish": "已恢复 · 重启以完成",
    "NoMount is resumed. It comes back on at the next boot. The phone restarts straight away; anything unsaved in other apps is lost.":
      "NoMount 已恢复，会在下次开机时重新启用。手机会立即重启；其他应用中未保存的内容会丢失。",
    "skipped by you": "已被你跳过",
    "· tap to run a check": "· 点击运行检查",
    "Only your plan was checked": "只检查了你的计划",
    "· tap to check the device too": "· 点击同时检查设备",
    "Not fully checked yet": "尚未完全检查",
    "Nothing found": "未发现问题",
    "engine down": "引擎离线",
    "not checked": "未检查",
    "guard tripped": "保护已触发",
    "plan only": "仅计划",
    "all clear": "全部正常",
    "The engine is not answering, so nothing here describes what is being served.":
      "引擎没有应答，所以这里的内容都不能说明正在提供什么。",
    "The Suite disabled itself, so nothing is being injected.": "Suite 已自行停用，所以没有注入任何内容。",
    "Nothing is being injected, so a clean result below says nothing about how you look to an app.":
      "没有注入任何内容，所以下面的干净结果并不能说明你在应用眼中的样子。",
    "Re-arm it in Bootloop guard below, then reboot.": "请在下方的开机循环保护中重新启用，然后重启。",
    "This report carries no checks, so it says nothing about this device - not that there is nothing to report. Re-run the check.":
      "这份报告不含任何检查，所以它对本设备说明不了任何问题 - 并不是说没有可报告的内容。请重新运行检查。",
    "Everything that passed is left out. Items tagged “a detector can see this” are visible to apps; the rest are for information.":
      "通过的项目都已省略。标记为“检测器能看到”的项目对应用可见；其余仅供参考。",
    "This report covers what your module set will do at the next boot. Nothing on the device itself was measured, so nothing here says whether what you serve is detectable.":
      "这份报告只涵盖你的模块组合在下次开机时会做什么。设备本身没有被测量，所以这里无法说明你提供的内容是否可被检测。",
    "Check the device": "检查设备",
    "Not a complete answer": "结果不完整",
    "Not everything could be measured": "并非所有项目都能测量",
    "Read what is above first; several of these depend on it.": "请先阅读上面的内容；其中几项依赖于它。",
    "The usual reason is timing: the boot pass runs before any app has opened an injected file, so the checks that need a running app cannot answer then. Run them now that the device is up.":
      "通常是时机问题：开机检查在任何应用打开注入文件之前就运行了，所以需要应用运行的检查当时无法作答。现在设备已启动，请运行它们。",
    "Run them now": "立即运行",
    "What was measured": "测量内容",
    "(nothing recorded)": "（无记录）",
    "Report copied.": "报告已复制。",
    "Clipboard unavailable. The report is in Raw report, ready to select.": "剪贴板不可用。报告在“原始报告”中，可以直接选择。",
    "Run the check first.": "请先运行检查。",
    "previous · re-armed": "上次 · 已重新启用",
    "Kept from the boot that tripped the guard, which has since been re-armed. Not live state.":
      "保留自触发保护的那次开机，保护此后已重新启用。不是当前状态。",
    "engine binary missing": "引擎程序缺失",
    "mount pass never ran": "挂载流程未运行",
    "crash loop": "崩溃循环",
    "Saved when a boot found no runnable engine binary. Not live state.": "在某次开机找不到可运行的引擎程序时保存。不是当前状态。",
    "Written by a boot whose manager never ran the mount pass, so nothing was injected.":
      "由一次管理器没有运行挂载流程的开机写入，所以没有注入任何内容。",
    "Saved when system_server kept restarting before boot completed. Not live state.":
      "在 system_server 于开机完成前反复重启时保存。不是当前状态。",
    "See what happened": "查看发生了什么",
    "⚠️ The bootloop guard tripped and disabled the Suite.": "⚠️ 开机循环保护已触发并停用了 Suite。",
    "Nothing is being injected": "当前没有注入任何内容",
    "until you re-arm it.": "，直到你重新启用它。",
    "⛔ The mount pass never ran this boot, so": "⛔ 本次开机挂载流程没有运行，所以",
    ". On KernelSU that means the manager has no metamodule support: update it.":
      "。在 KernelSU 上，这表示管理器不支持元模块：请更新它。",
    ". Another metamodule (": "。另一个元模块（",
    ") holds the metamodule slot, so the manager never calls NoMount: remove it, or reinstall NoMount.":
      "）占用了元模块位置，所以管理器从不调用 NoMount：请移除它，或重新安装 NoMount。",
    "⚠️ An earlier boot recorded an incident. The Suite is running now — this is a saved record, not current state.":
      "⚠️ 之前的一次开机记录了故障。Suite 现在正在运行 — 这是保存的记录，不是当前状态。",
    "Replace the saved baseline?": "替换已保存的基线？",
    "Compare checks this device against the baseline you saved when you were happy with it. A new one overwrites that reference with today's state, including anything that has drifted since. The old baseline cannot be recovered.":
      "“比较”会把本设备与你满意时保存的基线对照。新基线会用今天的状态覆盖它，包括此后发生的任何变化。旧基线无法恢复。",
    "Replace": "替换",
    "Baseline saved": "基线已保存",
    "Could not save the baseline": "无法保存基线",
    "Compare did not run": "比较未运行",
    "Changed since the baseline · see output": "与基线相比有变化 · 查看输出",
    "Not every field was compared · see output": "并非每个字段都已比较 · 查看输出",
    "No baseline yet. Save one first": "还没有基线。请先保存一个",
    "Matches the baseline": "与基线一致",
    "Compare gave no verdict · see output": "比较没有给出结论 · 查看输出",
    "Write diagnostics to /sdcard/Download?": "将诊断信息写入 /sdcard/Download？",
    "Any app with storage permission can read that folder. The check report, the fingerprint, your rule list and your mount table go there. The apps you hide from, and what is being spoofed, are deliberately left out of a shared destination.":
      "任何拥有存储权限的应用都能读取该文件夹。检查报告、指纹、规则列表和挂载表会写到那里。你隐藏的应用以及被伪装的内容，会被刻意排除在共享位置之外。",
    "Export failed": "导出失败",
    "Backup": "备份",
    "Back up": "备份",
    "Restore": "恢复备份",
    "Saving...": "正在保存...",
    "Looking...": "正在查找...",
    "Restoring...": "正在恢复...",
    "Your settings in one file, readable by root only. Uninstalling the Suite deletes it.": "把你的设置保存为一个仅 root 可读的文件。卸载 Suite 会删除它。",
    "Copy to Download": "复制到 Download",
    "Copy the newest backup to Download?": "把最新的备份复制到 Download？",
    "The private backup is deleted if you uninstall the Suite. A copy in Download stays, but any app with storage access can read it, and it lists the apps you hide from. Move it somewhere private, then delete the copy.": "卸载 Suite 会删除私密备份。Download 中的副本会保留，但任何拥有存储权限的应用都能读取它，而且它列出了你对其隐藏的应用。请把它移到私密的位置，然后删除副本。",
    "Copy": "复制",
    "Copied to Download": "已复制到 Download",
    "Delete the copy": "删除副本",
    "Delete this backup?": "删除这个备份？",
    "There is no private backup with this name, so this may be your only one.": "没有同名的私密备份，这可能是唯一的一份。",
    "Copy deleted": "副本已删除",
    "Backup saved": "备份已保存",
    "No backup yet. Tap Back up first.": "还没有备份。请先点“备份”。",
    "Private": "私密",
    "In Download": "在 Download 中",
    "No backup found. To use one from another phone, put it in Download.": "没有找到备份。要使用其他手机的备份，请把它放到 Download。",
    "This file was in Download, where other apps can change it. Check the entries first.": "该文件来自 Download，其他应用可以改动它。请先检查各条目。",
    "Saved, but Restore will refuse it until you fix one entry.": "已保存，但有一个条目需要修正，否则恢复时会被拒绝。",
    "Undo": "撤销",
    "Hidden again": "已重新隐藏",
    "Put back": "已放回",
    "Put back · reboot to finish": "已放回 · 重启后完成",
    "Nothing taken over": "没有接管任何挂载",
    "Nothing taken over · see output": "没有接管任何挂载 · 查看输出",
    "nothing changed": "没有变化",
    "Another NoMount built in": "内核中有另一个 NoMount",
    "this kernel has another NoMount built in, and the Suite’s engine cannot run beside it. Use a kernel without it.":
      "这个内核内置了另一个 NoMount，Suite 的引擎无法与它同时运行。请使用不含它的内核。",
    "the kernel changed, and the Suite kept only the engine for the old one. Reinstall the Suite zip, then reboot.":
      "内核已更换，而 Suite 只保留了旧内核的引擎。请重新安装 Suite 的 zip，然后重启。",
    "this version of the Suite has no engine for this kernel. Update the Suite, then reboot.":
      "这个版本的 Suite 没有适用于此内核的引擎。请更新 Suite，然后重启。",
    ". FinaSU serves your modules itself, because the Suite has no engine for this kernel.":
      "。Suite 没有适用于此内核的引擎，所以由 FinaSU 自己提供你的模块。",
    ". The manager did not run NoMount’s mount script. Reboot. If it happens again, tap Report a problem in Checks.":
      "。管理器没有运行 NoMount 的挂载脚本。请重启。如果再次出现，请在“检查”中点“反馈问题”。",
    "Open GitHub": "打开 GitHub",
    "Opening...": "正在打开…",
    "Still finds root?": "仍能发现 root？",
    "It is not installed.": "该应用未安装。",
    "NoMount’s engine is not running, so nothing is hidden. Open Status.": "NoMount 的引擎没有运行，所以没有隐藏任何内容。请打开“状态”。",
    "It is shown until reboot. Tap Hide again.": "它被设为显示到重启。请点“重新隐藏”。",
    "It is on your list, but not hidden now. Tap Apply now, or Reload on Status.": "它在你的列表中，但现在没有隐藏。请点“立即应用”，或在“状态”中点“重新加载”。",
    "It is not on your hide list. Add it with Hide from app.": "它不在你的隐藏列表中。请用“对应用隐藏”添加。",
    "It was open before you hid it, so it can remember what it saw. Restart it.": "它在你隐藏之前就已打开，可能记得看到过的内容。请重启该应用。",
    "Not measured: whether it was open before you hid it. Restart it to be sure.": "未测量：它是否在你隐藏之前就已打开。为保险起见，请重启该应用。",
    "Umount modules is on for it. Restart the app, or use Take over in Rules.": "已对它开启“卸载模块”。请重启该应用，或在“规则”中使用“接管”。",
    "Turn on Umount modules for it in your root manager, then restart it.": "请在 root 管理器中对它开启“卸载模块”，然后重启该应用。",
    "Umount modules is off for it in your root manager. Turn it on, then restart it.": "root 管理器中没有对它开启“卸载模块”。请开启，然后重启该应用。",
    "Not measured: the mounts it can see. Open the app, then tap this again.": "未测量：它能看到的挂载。请打开该应用，然后再点一次。",
    "Not measured: the mounts it can see.": "未测量：它能看到的挂载。",
    "Not measured: the list of installed apps could not be read. Try again.": "未测量：无法读取已安装应用的列表。请重试。",
    "Not measured: whether it is hidden now.": "未测量：它现在是否已隐藏。",
    "Not measured: the files that stay visible to hidden apps.": "未测量：对已隐藏应用仍然可见的文件。",
    "It is not hidden now. Tap Reload on Status.": "它现在没有隐藏。请在“状态”中点“重新加载”。",
    "Not measured: whether Umount modules is on for it in your root manager.": "未测量：root 管理器中是否对它开启了“卸载模块”。",
    "no answer": "没有应答",
    "It sees 1 file that stays visible to hidden apps. See Always visible in Hiding.": "它能看到 1 个对已隐藏应用仍然可见的文件。请查看“隐藏”中的“始终可见”。",
    "NoMount found nothing it can fix for this app.": "NoMount 没有发现自己能为此应用解决的问题。",
    "NoMount does not hide the root manager app, Zygisk, changed properties or an unlocked bootloader, and it does not fix Play Integrity.":
      "NoMount 不隐藏 root 管理器应用、Zygisk、被修改的属性或已解锁的 bootloader，也不能修复 Play Integrity。",
    "Tick one app to unhide, or tap ✕ on its row": "只勾选一个要取消隐藏的应用，或点它那一行的 ✕",
    "This is fine for me": "我可以接受",
    "Moved to Accepted": "已移到“已接受”",
    "Back in the findings": "已移回发现列表",
    "accepted": "已接受",
    "NoMount comes back on at the next boot.": "NoMount 将在下次开机时恢复。",
    "NoMount comes back on": "NoMount 恢复运行",
    "your module choice is saved": "你的模块选择已保存",
    "your settings are restored": "你的设置已恢复",
    "Pick a backup": "选择一个备份",
    "Open": "打开",
    "Nothing to restore. It matches your settings": "无需恢复，它与当前设置相同",
    "This would change": "以下内容将被更改",
    "Hiding options": "隐藏选项",
    "Always visible files": "始终可见的文件",
    "Modules not served": "不提供的模块",
    "Mounts left alone": "不接管的挂载",
    "Accepted findings": "已接受的发现",
    "replaced": "替换",
    "added": "新增",
    "removed": "移除",
    "Settings not listed stay as they are. This needs a reboot.": "未列出的设置保持不变。需要重启。",
    "Restored · reboot to finish": "已恢复 · 重启以完成",
    "Your settings are restored. The phone restarts straight away; anything unsaved in other apps is lost.":
      "你的设置已恢复。手机会立即重启；其他应用中未保存的内容会丢失。",
    "No incident to copy.": "没有可复制的故障记录。",
    "Incident copied.": "故障记录已复制。",
    "Clipboard unavailable. Long-press the text in the card to select it.": "剪贴板不可用。请长按卡片中的文字来选择。",
    "Delete the incident record?": "删除故障记录？",
    "The saved record of the failed boot is removed for good. It is the only copy of what the Suite saved about that boot. Copy incident keeps a copy first.":
      "这次失败开机的记录将被永久删除。这是 Suite 关于那次开机所保存内容的唯一副本。可先用“复制故障记录”保留一份。",
    "Delete": "删除",
    "Incident record cleared": "故障记录已清除",
    "the delete was refused": "删除被拒绝",
    "Blocked. The bootloop guard disabled the Suite, so nothing is injected. Re-arm it in Checks → Bootloop guard, then reboot.":
      "已阻止。开机循环保护停用了 Suite，所以没有注入任何内容。请在 检查 → 开机循环保护 中重新启用，然后重启。",

    "Unknown: the module list could not be read.": "未知：无法读取模块列表。",
    "No modules installed.": "没有安装模块。",
    "su backend": "su 后端",
    "skipped": "已跳过",
    "not live": "未生效",
    "nothing to inject": "无需注入",
    "not served": "未提供",
    "mounts unknown": "挂载未知",
    "mountless": "无挂载",
    "The NoMount Suite metamodule itself.": "NoMount Suite 元模块本身。",
    "Provides su; not injected by the Suite.": "提供 su；不由 Suite 注入。",
    "Has a disable / remove / skip_mount marker, so the Suite leaves it alone.": "带有 disable / remove / skip_mount 标记，所以 Suite 不处理它。",
    "The plan could not be read, so what this module contributes is unknown.": "无法读取计划，所以不清楚此模块提供了什么。",
    "Planned, but the engine holds no rule from it. Press Reload on Status.": "已计划，但引擎中没有来自它的规则。请在状态页按重新加载。",
    "Planned, but the engine holds no rule from it. Its files are on my_* partitions, which change only at boot: reboot.":
      "已计划，但引擎中没有来自它的规则。它的文件位于 my_* 分区，这些分区只在开机时变更：请重启。",
    "Planned, but the engine holds no rule from it. Press Reload on Status; its my_* files wait for the next boot.":
      "已计划，但引擎中没有来自它的规则。请在状态页按重新加载；它的 my_* 文件要等到下次开机。",
    "The engine's rule list could not be read, so whether it is served is unknown.": "无法读取引擎的规则列表，所以不清楚它是否已提供。",
    "Served by a real bind mount, not an injection: a my_* target is bound unless the my_hookless trial is on.":
      "由真实 bind 挂载提供，而不是注入：除非开启 my_hookless 试验，否则 my_* 目标会被 bind 挂载。",
    "This module ships no files the Suite can serve: scripts, zygisk, binaries, or an empty partition directory.":
      "此模块没有 Suite 可提供的文件：只有脚本、zygisk、二进制文件或空的分区目录。",
    "The mount table could not be read, so this module's visibility is unknown. Not a claim that it owns no mount":
      "无法读取挂载表，所以此模块的可见性未知。并不表示它没有挂载",
    "Nothing this module owns appears in the mount table": "挂载表中没有出现属于此模块的任何内容",
    "Unknown — the engine did not answer.": "未知 — 引擎没有应答。",
    "No rules active.": "没有生效的规则。",
    "(no match)": "（无匹配）",
    "Could not check for a saved baseline, nothing was changed": "无法检查是否已有保存的基准，未做任何更改",
    "App names and icons have not loaded. Close this page and open it again.": "应用名称和图标尚未加载。请关闭此页面后重新打开。",
    "Unknown: the list could not be read.": "未知：无法读取列表。",
    "managed automatically; it goes when the module that asked for it goes": "自动管理；请求它的模块移除时它也随之移除",
    "from a module": "来自模块",
    "Nothing hidden.": "没有隐藏任何内容。",
    "saved, not live yet": "已保存，尚未生效",
    "the engine is not serving it": "引擎没有提供它",
    "saved": "已保存",
    "my_* paths change only at boot, so reboot to hide it": "my_* 路径只在开机时变更，所以重启后才会隐藏",
    "reboot": "重启",
    "refused": "已拒绝",
    "this ROM has no such path": "此 ROM 没有这个路径",
    "nothing to hide": "无需隐藏",
    "not applied": "未应用",
    "Stop hiding": "停止隐藏",
    "Enter an absolute path": "请输入绝对路径",
    "An absolute path, on one line": "绝对路径，单行",
    "That path becomes visible again to every app the moment it next looks, and the entry is removed from your list. A module that hid it will hide it again on the next boot; one you added by hand will not come back.":
      "该路径会在下次被查看时重新对所有应用可见，并从你的列表中移除。由模块隐藏的路径会在下次开机时再次被隐藏；你手动添加的则不会恢复。",
    "my_* paths change only at boot, so it stays hidden until the next boot and is visible to every app after that, unless a module still hides it. The entry is removed from your list.":
      "my_* 路径只在开机时变更，所以它会保持隐藏到下次开机，之后对所有应用可见，除非仍有模块隐藏它。该条目会从你的列表中移除。",
    "No longer hidden": "已不再隐藏",
    "Unknown: the list of mounts taken over could not be read.": "未知：无法读取已接管挂载的列表。",
    "taken over": "已接管",
    "(other)": "（其他）",
    "stale entry": "过期条目",
    "taken over unknown": "接管情况未知",
    "coverage unchecked": "覆盖未检查",
    "none": "无",
    "Reloaded": "已重新加载",
    "not used": "未使用",
    "needs --include-dirs": "需要 --include-dirs",
    "(no output)": "（无输出）",
    "the root manager ran the command but did not return its result": "root 管理器执行了命令，但没有返回结果",
    "hidden": "已隐藏",
    "overlay": "叠加层",
    "vfs + overlay": "vfs + 叠加层",
    "suite": "Suite",
    "clean": "无问题",
    "No answer from the scan.": "扫描没有应答。",
    "left alone": "保持不动",
    "already served": "已在提供",
    "would take over": "将被接管",
    "would empty": "将被清空",
    "would unmount": "将被卸载",
    "would unhide": "将取消隐藏",
    "cannot be taken over": "无法接管",
    "deferred to next boot": "推迟到下次开机",
    "Nothing to take over (per the last Scan)": "没有可接管的内容（根据上次扫描）",
    "Take over other modules' mounts?": "接管其他模块的挂载？",
    "Each bind another module made is re-served as a Prism injection and then unmounted. The files still reach apps; the mounts stop existing. Hook-framework binds are left alone. If another module ships the same file, that module's file is used instead. To keep a module's mounts, choose Leave alone for it, then reboot.":
      "其他模块创建的每个 bind 挂载都会改为 Prism 注入提供，然后卸载。文件仍会送达应用；挂载本身不再存在。Hook 框架的 bind 挂载保持不动。如果另一个模块自带同一文件，则改用那个模块的文件。要保留某个模块的挂载，请为它选择“不接管”，然后重启。",
    "Deferred: my_* mounts cannot be taken over while Android is running": "已推迟：Android 运行期间无法接管 my_* 挂载",
    "Taken over, with my_* mounts deferred": "已接管，my_* 挂载已推迟",
    "Mounts taken over": "挂载已接管",
    "Scan did not run": "扫描未运行",
    "the command failed": "命令失败",
    "the script failed": "脚本失败",
    "Nothing to hide on this device": "此设备上没有需要隐藏的内容",
    "Hide this path": "隐藏此路径",
    "That path has characters nomount won't take": "该路径包含 nomount 不接受的字符",
    "unknown: the engine did not answer": "未知：引擎没有应答",
    "⚠️ A system APK changed.": "⚠️ 有系统 APK 发生了变化。",
    ". Until then, apps over those APKs can force-close.": "。在此之前，基于这些 APK 的应用可能会强制关闭。",
    "Clear every injection rule?": "清除所有注入规则？",
    "Every file your modules add outside my_* partitions disappears straight away and apps see the stock ROM there; anything relying on an injected file may misbehave until you put them back. my_* rules stay until the next boot, because those paths change only at boot. Nothing is uninstalled: Reload brings the rest back, mounts taken over come back at the next Take over, and a reboot restores all of it.":
      CLEAR_ZH,
    "Rules cleared": "规则已清除",
    "Rules cleared, but the hide list could not be re-applied: those apps are not hidden": "规则已清除，但无法重新应用隐藏列表：这些应用没有被隐藏",
    "Re-arm the bootloop guard?": "重新启用开机循环保护？",
    "The record of the boot that failed is kept as incident.prev, and Copy incident on the card still works until the next one. The Suite stays off until you reboot, and if that boot fails, it parks again.":
      "失败那次开机的记录会保存为 incident.prev，卡片上的“复制故障记录”在下一次故障前仍然可用。Suite 会保持关闭，直到你重启；如果那次开机失败，它会再次暂停。",
    "Re-arm": "重新启用",
    "Guard re-armed · reboot to finish": "保护已重新启用 · 重启以完成",
    "Changed since the last good boot": "自上次正常开机后有变化",
    "This may be the cause, but that is not certain.": "它可能是原因，但并不确定。",
    "One of these may be the cause. Which one cannot be told, so turn off one per try.":
      "原因可能是其中之一，但无法判断是哪一个，所以每次只关闭一个来尝试。",
    "Android changed too, so it may also be the update.": "Android 也更新了，所以原因也可能是系统更新。",
    "New": "新安装",
    "Updated": "已更新",
    "another update is waiting": "另有更新待安装",
    "Turn off": "关闭",
    "Turning off...": "关闭中...",
    "It may be the cause, but that is not certain. The module is turned off and the Suite comes back at the next boot. If that boot fails, the Suite parks again. To turn the module on again, use the module list in your root manager.":
      "它可能是原因，但并不确定。该模块会被关闭，Suite 会在下次开机时恢复。如果那次开机失败，Suite 会再次暂停。要重新开启该模块，请使用 root 管理器的模块列表。",
    "It may be the cause, but that is not certain. The module is turned off and the Suite comes back at the next boot. If that boot fails, the Suite parks again. To turn the module on again, use the module list in your root manager. Its waiting update is installed too, but stays off.":
      "它可能是原因，但并不确定。该模块会被关闭，Suite 会在下次开机时恢复。如果那次开机失败，Suite 会再次暂停。要重新开启该模块，请使用 root 管理器的模块列表。它待安装的更新也会装上，但保持关闭。",
    "Module turned off · reboot to finish": "模块已关闭 · 重启以完成",
    "The module is off. The Suite comes back on at the next boot. It then takes two failed boots, not one, to park it again. The phone restarts straight away; anything unsaved in other apps is lost.":
      "模块已关闭，Suite 会在下次开机时恢复。这次需要连续两次开机失败才会再次停用，而不是一次。手机会立即重启；其他应用中未保存的内容会丢失。",
    "The module is off. The Suite comes back on at the next boot. The phone restarts straight away; anything unsaved in other apps is lost.":
      "模块已关闭，Suite 会在下次开机时恢复。手机会立即重启；其他应用中未保存的内容会丢失。",
    "The phone stopped while the installer loaded the engine module, so no other module is named here.":
      "手机在安装程序加载引擎模块时停止运行，所以这里不列出其他模块。",
    "The kernel crashed in the Suite's own engine, so no other module is named here.": "内核在 Suite 自己的引擎中崩溃，所以这里不列出其他模块。",
    "No good boot is on record to compare with, so no module can be named.": "没有可对比的正常开机记录，所以无法列出模块。",
    "The Suite itself changed since the last good boot, so no other module is named here.":
      "自上次正常开机后 Suite 自身有变化，所以这里不列出其他模块。",
    "The kernel changed since the last good boot, so no module is named here.": "自上次正常开机后内核有变化，所以这里不列出模块。",
    "No module is new or updated since the last good boot.": "自上次正常开机后没有新安装或更新的模块。",
    "The modules that changed since the last good boot are already off or removed.": "自上次正常开机后有变化的模块都已关闭或移除。",
    "There is no record of the failed boots, so no module can be named.": "没有开机失败的记录，所以无法列出模块。",
    "Reboot now?": "现在重启？",
    "The phone restarts straight away; anything unsaved in other apps is lost.": "手机会立即重启；其他应用中未保存的内容会丢失。",
    "The guard is re-armed. The Suite comes back on at the next boot. It then takes two failed boots, not one, to park it again. The phone restarts straight away; anything unsaved in other apps is lost.":
      "保护已重新启用，Suite 会在下次开机时恢复。这次需要连续两次开机失败才会再次停用，而不是一次。手机会立即重启；其他应用中未保存的内容会丢失。",
    "The guard is re-armed. The Suite comes back on at the next boot. The phone restarts straight away; anything unsaved in other apps is lost.":
      "保护已重新启用，Suite 会在下次开机时恢复。手机会立即重启；其他应用中未保存的内容会丢失。",
    "Reboot": "重启",
    "Could not reboot from here. Use the power menu.": "无法在此重启，请使用电源菜单。",
    "Boot log": "开机日志",
    "Copy boot log": "复制开机日志",
    "Boot log copied, app names left out.": "开机日志已复制，已略去应用名称。",
    "Clipboard unavailable. Long-press the log to select it.": "剪贴板不可用。请长按日志进行选择。",
    "Re-armed · reboot to finish": "已重新启用 · 重启以完成",
    "Armed · on probation, one failed boot parks it": "已启用 · 试用期内，一次开机失败即暂停",

    "Enter a package name, e.g. com.bank.app": "请输入包名，例如 com.bank.app",
    "Letters, digits, dots, underscores, and * for a pattern": "只能使用字母、数字、点、下划线，以及用作通配符的 *",
    "That entry is a pattern. Every app it matches stops being hidden, including any that install later, and the pattern itself is deleted from your list.":
      "该条目是一个通配符。它匹配的所有应用都会取消隐藏，包括之后安装的应用，通配符本身也会从列表中删除。",
    "This app sees your injected files again the moment it next looks, and the entry is removed from your list.":
      "此应用下次查看时将重新看到你注入的文件，该条目也会从列表中移除。",
    "Unknown — the hide list could not be read.": "未知 — 无法读取隐藏列表。",
    "No apps hidden yet.": "尚未隐藏任何应用。",
    "active": "生效中",
    "tap Apply": "点击立即应用",
    "not saved": "未保存",
    "not installed": "未安装",
    "pattern": "通配符",
    "no app matches yet": "暂无匹配的应用",
    "app list unreadable": "无法读取应用列表",
    "followed": "已跟随",
    "KernelSU did not answer": "KernelSU 没有应答",
    "settings unreadable": "无法读取设置",
    "engine did not answer": "引擎没有应答",
    "Apps set to “Umount modules” in KernelSU": "在 KernelSU 中设为“卸载模块”的应用",
    "Add this app": "添加此应用",
    "Follow KernelSU": "跟随 KernelSU",
    "Hide": "隐藏",
    "Restart app": "重启应用",
    "Restart these apps": "重启这些应用",
    "Not now": "暂不",
    "Closed. It starts fresh the next time you open it.": "已关闭。下次打开时会重新加载。",
    "Closed. They start fresh the next time you open them.": "已关闭。下次打开时会重新加载。",
    "It now sees the stock ROM, so your module changes don't apply inside it. If it is open, it keeps what it already saw until it restarts.":
      "它现在看到的是原厂 ROM，所以你的模块改动在它内部不生效。如果它正在运行，在重启之前会保留已经看到的内容。",
    "Unhiding...": "取消隐藏中...",
    "Hidden": "已隐藏",
    "Applied": "已应用",
    "Nothing found.": "未发现任何内容。",
    "Save so it survives reboot": "保存，以便重启后保留",
    "Apply now": "立即应用",
    "Show until reboot": "显示到重启",
    "Shown until reboot": "已显示，重启后恢复隐藏",
    "shown until reboot": "已显示，重启后恢复隐藏",
    "Hide again": "重新隐藏",
    "If it is open, it keeps what it already saw until it restarts.": "如果它正在运行，在重启之前会保留已经看到的内容。",
    "set in KernelSU": "在 KernelSU 中设置",
    "These are saved, but the engine did not answer, so whether they are in force right now is unknown.":
      "这些已保存，但引擎没有应答，所以不清楚它们当前是否生效。",
    "Nothing installed matches these yet. A pattern keeps watching, so an app installed later is hidden the moment it appears.":
      "目前没有已安装的应用匹配这些条目。通配符会持续监视，之后安装的应用一出现就会被隐藏。",
    "These apps are not installed. Each is hidden as soon as it is.": "这些应用尚未安装。每个应用一旦安装就会被隐藏。",
    "That entry has characters nomount won't take": "该条目包含 nomount 不接受的字符",
    "No matching installed app": "没有匹配的已安装应用",
    "Hiding covers every helper process.": "隐藏覆盖所有辅助进程。",
    "Hiding covers the app-zygote pool only.": "隐藏仅覆盖 app-zygote 进程池。",
    "Hiding covers the platform pool (99000-99999) only.": "隐藏仅覆盖平台进程池（99000-99999）。",
    "Helper processes are not hidden from.": "不对辅助进程隐藏。",
    "Engine not responding. This is the saved policy, not what the kernel is doing.": "引擎无响应。这是已保存的策略，不是内核当前的行为。",
    "Could not read the saved policy.": "无法读取已保存的策略。",
    "Could not read the saved setting.": "无法读取已保存的设置。",
    "Followed, but no driver answered.": "已跟随，但没有驱动应答。",
    "No KernelSU driver.": "没有 KernelSU 驱动。",
    "Package list unreadable, coverage unknown.": "无法读取包列表，覆盖范围未知。",
    "Follow anyway?": "仍然跟随？",
    "Follow anyway (hides from every app)": "仍然跟随（对所有应用隐藏）",
    "Stop following the KernelSU DenyList?": "停止跟随 KernelSU DenyList？",
    "Stop following": "停止跟随",
    "Helper processes your hidden apps run there see your injected files again the moment they next look. Detectors often run as one.":
      "你隐藏的应用在那里运行的辅助进程，下次查看时会重新看到你注入的文件。检测器常以这种方式运行。",
    "Updated": "已更新",
    "known detector": "已知检测器",
    "looks for root": "检测 root",
    "wants superuser": "请求超级用户",
    "enumerates apps": "枚举应用",
    "Nothing left to pick. Scan again after installing apps.": "没有可选的了。安装应用后再扫描一次。",
    "Picked by default: known detectors and apps that look for a root manager. Apps that merely request superuser are left unpicked - those are usually your own root tools, and hiding shows them the stock tree instead of your module content.":
      "默认选中：已知检测器以及会查找 root 管理器的应用。仅请求超级用户权限的应用不会被选中 - 它们通常是你自己的 root 工具，隐藏后它们会看到原厂目录树，而不是你的模块内容。",
    "Applied, but the hide list could not be read back, so this cannot confirm which": "已应用，但无法读回隐藏列表，因此无法确认具体是哪些",
    "Added": "已添加",

    "engine ...": "引擎 ...",
    "engine offline": "引擎离线",
    "engine version unreadable": "无法读取引擎版本",
    "engine unreachable from this page": "此页面无法访问引擎",

    "Taking over...": "接管中...",
    "Adding...": "添加中...",
    "Applying...": "应用中...",
    "Clearing...": "清除中...",
    "Copying...": "复制中...",
    "Exporting...": "导出中...",
    "Hiding...": "隐藏中...",
    "Saving...": "保存中...",
    "Scanning...": "扫描中...",
    "Comparing...": "比较中...",
    "Always visible": "始终可见",
    "Keep visible": "保持可见",
    "Nothing kept visible.": "没有保持可见的文件。",
    "applied": "已应用",
    "Stop keeping it visible": "不再保持可见",
    "Stop": "停止",
    "Hidden apps stop seeing it after the reload this runs. Apps already running keep their view until they restart.":
      "此操作会重新加载，之后被隐藏的应用将看不到它。已在运行的应用在重启前保持原来的视图。",
    "Kept visible. Apps already running keep their view until they restart.": "已保持可见。已在运行的应用在重启前保持原来的视图。",
    "This fix is no longer offered. Run the check again.": "已不再提供此修复。请重新运行检查。",
    "Keep them visible": "保持它们可见",
    "Serve it": "提供它",
    "Leave it off": "保持关闭",
  };

  const ZH_HTML = {
    "Shows the app the stock filesystem. Use its <b>package name</b>, e.g. <code>com.bank.app</code>.":
      "让应用看到原厂文件系统。请使用它的<b>包名</b>，例如 <code>com.bank.app</code>。",
    "<b>Scan</b> suggests; you pick.": "<b>扫描</b>给出建议，由你挑选。",
    "<b>Patterns</b>: <code>*.duckdetector</code>. A * may start or end the name; keep 4+ other characters.":
      "<b>通配符</b>：<code>*.duckdetector</code>。* 只能放在名称开头或结尾；其余字符至少 4 个。",
    "Injections aren't mounts, so the DenyList does nothing alone. <b>Follow</b> asks the kernel per app.":
      "注入不是挂载，所以 DenyList 本身不起作用。<b>跟随</b>会按应用询问内核。",
    "⚠ Global <b>umount by default</b> makes this cover nearly every app. Refused unless forced.":
      "⚠ 全局<b>默认卸载</b>会让它覆盖几乎所有应用。除非强制，否则会被拒绝。",
    "Make a <b>stock ROM file</b> disappear, for a path that is itself the tell, like <code>install-recovery.sh</code>.":
      "让某个<b>原厂 ROM 文件</b>消失，适用于路径本身就是特征的情况，比如 <code>install-recovery.sh</code>。",
    "<b>Scan</b> finds root leftovers in the ROM. Mountless finds none, correct.":
      "<b>扫描</b>会找出 ROM 中的 root 残留。无挂载时找不到任何残留，这是正常的。",
    "A module that <b>bind-mounts its own content</b> leaves a mount any scanner can read. NoMount can take it over: apps get the same files, without the mount.":
      "<b>自行 bind 挂载内容</b>的模块会留下任何扫描器都能读到的挂载。NoMount 可以接管它：应用得到相同的文件，但没有挂载。",
    "After each boot script, again at 45s; pre-zygote with <code>my_hookless</code>.":
      "在每个开机脚本之后运行，45 秒时再运行一次；开启 <code>my_hookless</code> 时在 zygote 之前运行。",
    "<b>Save a baseline</b> records how this device looks now. <b>Compare</b> shows what changed since. <b>Export</b> writes a bug-report zip to <code>/sdcard/Download</code>.":
      "<b>保存基线</b>会记录设备现在的样子。<b>比较</b>会显示此后的变化。<b>导出</b>会把问题报告 zip 写入 <code>/sdcard/Download</code>。",
    "Report, fingerprint, rules, mount table, as one zip to attach to an issue. To report a problem, <b>Report a problem</b> above is enough.":
      "报告、指纹、规则、挂载表，打包成一个 zip 附到 issue 中。要反馈问题，用上面的<b>反馈问题</b>就够了。",
    "unknown <small>probe did not run</small>": "未知 <small>探测未运行</small>",
    "unknown <small>no KernelSU-family manager here</small>": "未知 <small>此处没有 KernelSU 系管理器</small>",
    "in kernel <small>no su file to find</small>": "内置于内核 <small>没有 su 文件</small>",
    "off <small>KernelSU sucompat is off</small>": "关闭 <small>KernelSU sucompat 已关闭</small>",
    "There are no mounts because there is nothing being served. This card cannot say anything about how you look to an app until the engine answers. Open <b>Checks</b>.":
      "没有挂载，是因为没有提供任何内容。在引擎应答之前，此卡片无法判断你在应用眼中的样子。请打开<b>检查</b>。",
    "None of the readings on this card ran here, so this says nothing either way - it is not a clean result. This is usually a shell with no <code>PATH</code>. The check in Checks runs outside this page and measures the same thing.":
      "此卡片上的读数都没有运行，所以无法得出任何结论 - 这不代表结果干净。通常是 shell 没有 <code>PATH</code>。“检查”中的检查在此页面之外运行，测量的是同样的内容。",
    "The last 200 lines of <code>/data/adb/nomount/boot.log</code>. Copy leaves app names out.":
      "<code>/data/adb/nomount/boot.log</code> 的最后 200 行。复制时会略去应用名称。",
    "Nothing has read the mount table here yet, so this says nothing either way. Open <b>Checks</b>.":
      "这里还没有读取过挂载表，所以无法得出任何结论。请打开<b>检查</b>。",
    "The engine is not answering, so there is nothing to check yet. Use <b>Report a problem</b> to save the details in one file.":
      "引擎没有应答，所以暂时没有可检查的内容。请用<b>反馈问题</b>把详细信息保存到一个文件中。",
    "Not checked yet. Press <b>Re-run</b>.": "尚未检查。请按<b>重新运行</b>。",
    "<b>Next:</b> reboot to finish this one.": "<b>下一步：</b>重启以完成此项。",
    "Module files <b>every app sees</b>, hidden apps included. For a file zygote already maps, like a Zygisk library: hidden apps see it in their maps anyway.":
      "<b>所有应用都能看到</b>的模块文件，包括被隐藏的应用。适用于 zygote 已映射的文件，比如 Zygisk 库：被隐藏的应用反正也会在自己的 maps 中看到它。",
    "Saved in <code>/data/adb/nomount/public.txt</code>. Changes reload the rules; apps already running keep their view until they restart.":
      "保存在 <code>/data/adb/nomount/public.txt</code> 中。更改会重新加载规则；已在运行的应用在重启前保持原来的视图。",
    "For a file a module adds. A file that replaces a stock one stays hidden, except under <code>fonts/</code> and <code>framework/</code>, which engine 1.36.15 or newer keeps visible already.":
      "适用于模块新增的文件。替换原厂文件的文件会保持隐藏，<code>fonts/</code> 和 <code>framework/</code> 下的除外，1.36.15 或更新的引擎已让它们可见。",
  };

  const RE = [], RE_HTML = [];
  function P(re, to) { RE.push([re, to]); }
  function H(re, to) { RE_HTML.push([re, to]); }
  P(/^Turn off (.+)\?$/, (m, a) => "关闭 " + a + "？");
  P(/^Could not turn the module off\. (.*)$/, (m, a) => "无法关闭该模块。" + a);
  const has = Object.prototype.hasOwnProperty;
  const norm = (s) => String(s).replace(/\s+/g, " ").trim();
  const t = (s) => tr(s) || s;
  const OWNER = {
    "the kernel engine": "内核引擎",
    "the kernel": "内核",
    "the engine module": "引擎模块",
    "the kernel build": "内核构建",
    "the kernel, or a module/kernel version mismatch": "内核，或模块与内核版本不匹配",
    "the mount pass": "挂载流程",
    "the state directory": "状态目录",
    "a previous boot": "之前的某次开机",
    "a rule change made since boot": "开机后的规则更改",
    "another module's installer": "另一个模块的安装程序",
    "a mount made outside /data/adb": "/data/adb 之外的挂载",
    "a mount from outside /data/adb/modules": "/data/adb/modules 之外的挂载",
    "a hook framework": "hook 框架",
  };
  const owners = (s) => has.call(OWNER, s) ? OWNER[s] :
    s.split(", ").map(function (o) { return has.call(OWNER, o) ? OWNER[o] : o; }).join("、");
  const them = (w) => (w === "them" || w === "they are" ? "它们" : "它");

  P(/^(\d+)h ago$/, "$1 小时前");
  P(/^(\d+)d ago$/, "$1 天前");
  P(/^(\d+) min ago$/, "$1 分钟前");
  P(/^The nomount binary could not be run(: .*)?\. Re-flash the Suite zip\.$/, (m, e) =>
    "无法运行 nomount 程序" + (e ? "：" + e.slice(2) : "") + "。请重新刷入 Suite zip。");
  P(/^modules injected · (.+)$/, (m, a) => "模块已注入 · " + a.split(" · ").map(t).join(" · "));
  P(/^(\d+) planned files? not served yet\. Press Reload$/, "$1 个计划文件尚未提供。请按重新加载");
  P(/^(\d+) my_\* files? not served until the next boot\. Reboot$/, "$1 个 my_* 文件要到下次开机才会提供。请重启");
  P(/^The engine is up but refused the rule list \(errno (\d+)\), so what it serves is unknown\. Press refresh to ask again; boot\.log or dmesg may say why\.$/,
    "引擎在运行，但拒绝了规则列表请求（errno $1），所以不清楚它正在提供什么。请按刷新重试；boot.log 或 dmesg 可能会说明原因。");
  P(/^(\d+) findings? · see Checks$/, "$1 项发现 · 查看检查");
  P(/^(\d+) findings? · open Checks$/, "$1 项发现 · 打开检查");
  P(/^no rules: (\d+) planned file\(s\) unserved, press Reload$/, "没有规则：$1 个计划文件未提供，请按重新加载");
  P(/^(\d+) of ours · my_\* binds?$/, "$1 个属于我们 · my_* bind 挂载");
  P(/^none of ours · (\d+) left by design$/, "没有属于我们的 · $1 个按设计保留");
  P(/^(\S+) · tell$/, "$1 · 特征");
  P(/^from (.+?)( · module no longer installed)?$/, (m, a, b) => "来自 " + owners(a) + (b ? " · 模块已不再安装" : ""));
  P(/^(\d+) finding\(s\) in the mount table$/, "挂载表中有 $1 项发现");
  P(/^(\d+) real binds? any app can read$/, "$1 个任何应用都能读到的真实 bind 挂载");
  P(/^Mountless · (\d+) my_\* binds?$/, "无挂载 · $1 个 my_* bind 挂载");
  P(/^Mountless · (\d+) mounts? by design$/, "无挂载 · $1 个挂载按设计保留");
  P(/^the Suite adds none it can avoid; (\d+) left in place on purpose$/, "Suite 没有添加任何可避免的挂载；$1 个是有意保留的");
  P(/^Mount surface is clean, but a scanner can still read: (.*)\. These are properties and boot state, not mounts; nothing on this page changes them\.$/,
    (m, a) => "挂载层面是干净的，但扫描器仍能读到：" + a.split(", ").map(t).join("，") + "。这些是属性和启动状态，不是挂载；此页面无法改变它们。");
  P(/^boot (\d+|\?)\/3$/, "开机 $1/3");
  P(/^(\d+) findings? worth reading(?: \((\d+) need a reboot to finish\))?(?:, and (\d+) check\(s\) had nothing to look at)?$/,
    (m, n, r, u) => n + " 项发现值得一看" + (r ? "（" + r + " 项需要重启才能完成）" : "") + (u ? "，另有 " + u + " 项检查没有可查看的对象" : ""));
  P(/^not fully measured \((\d+) check\(s\) had nothing to look at(?:, plus (\d+) findings?)?\)$/,
    (m, u, w) => "未完全测量（" + u + " 项检查没有可查看的对象" + (w ? "，另有 " + w + " 项发现" : "") + "）");
  P(/^· checked (.+?)( · re-checking…)?$/, (m, a, b) => "· " + t(a) + "检查" + (b ? " · 正在重新检查…" : ""));
  P(/^· (\d+) checks? had nothing to look at$/, "· $1 项检查没有可查看的对象");
  P(/^Checked (.+?) · (.+?)(?: · (.+?))? ?·?$/, (m, a, s, v) =>
    t(a) + "检查 · " + s.split(" + ").map(t).join(" + ") + (v ? " · " + t(v) : ""));
  P(/^(\d+) findings?$/, "$1 项发现");
  P(/^(\d+) not measured$/, "$1 项未测量");
  P(/^(\d+) checks? ran across (.+)\. Nothing (else )?to report\.$/, (m, n, s, e) =>
    n + " 项检查覆盖了" + s.split(" and ").map(t).join("和") + "。没有" + (e ? "其他" : "") + "需要报告的内容。");
  P(/^(\d+) checks? had nothing to look at when this ran, so (it is|they are) not (?:a pass|passes)\. (.*)$/,
    (m, n, w, rest) => n + " 项检查运行时没有可查看的对象，所以" + them(w) + "不算通过。" + t(rest));
  P(/^Check did not run: (.*)$/, (m, a) => "检查未运行：" + a);
  P(/^Exported to (\S+)( - attach that file to the issue)?$/, (m, p, b) =>
    "已导出到 " + p + (b ? " - 请把该文件附到 issue 中" : ""));
  P(/^Could not delete the incident record; it is still there\. ?(.*)$/, (m, a) => "无法删除故障记录；它仍然存在。" + t(a));
  P(/^(.*) · tap for details$/, (m, a) => t(a) + " · 点击查看详情");
  P(/^Hidden from (\d+) apps?$/, (m, n) => "已对 " + n + " 个应用隐藏");
  P(/^(\d+) files? (added|changed|removed)((?:, \d+ (?:changed|removed))*)$/, (m, n, v, rest) => {
    const w = { added: "新增", changed: "更新", removed: "移除" };
    return w[v] + " " + n + " 个文件" + rest.replace(/, (\d+) (changed|removed)/g, (x, k, d) => "，" + w[d] + " " + k + " 个");
  });
  P(/^Why does (.+) still find root\?$/, "为什么 $1 仍能发现 root？");
  P(/^It can see (\d+) module mounts?(?:: (.+))?\.$/, (m, n, s) => "它能看到 " + n + " 个模块挂载" + (s ? "：" + s : "") + "。");
  P(/^It sees (\d+) files that stay visible to hidden apps\. See Always visible in Hiding\.$/, "它能看到 $1 个对已隐藏应用仍然可见的文件。请查看“隐藏”中的“始终可见”。");
  P(/^Could not open a browser\. Go to (\S+), then Issues\.$/, "无法打开浏览器。请访问 $1，然后进入 Issues。");
  P(/^\. FinaSU did not call NoMount: its Folk Mount setting is (.+?)\. Set it to Automatic, then reboot\.$/, (m, s) =>
    "。FinaSU 没有调用 NoMount：它的 Folk Mount 设置是" + (s === "not Automatic" ? "其他模式" : "“" + s + "”") + "。请改为“自动”（Automatic），然后重启。");
  P(/^Accepted \((\d+)\)$/, "已接受（$1）");
  P(/^(\d+) accepted$/, "已接受 $1 项");
  P(/^· (\d+) accepted$/, "· 已接受 $1 项");
  P(/^clean, (\d+) accepted$/, "无问题，已接受 $1 项");
  P(/^(\d+) waits? for a reboot$/, "$1 个等待重启");
  P(/^(\d+) hidden paths? refused by the safety check$/, "$1 个隐藏路径被安全检查拒绝");
  P(/^Reloaded, but (\d+) rules? could not be applied$/, (m, n) => "已重新加载，但有 " + n + " 条规则无法应用");
  P(/^⚠️ The Suite parked itself: (.*)$/, (m, a) => "⚠️ Suite 已自行停用：" + a);
  P(/^(\S+) crashed in code another module loaded, not in a file the Suite serves \(the Suite loads no code\)(?:\. Likely cause, one of: (.*?))?\.?$/,
    (m, p, a) => p + " 崩溃于另一个模块加载的代码中，而不是 Suite 提供的文件（Suite 不加载任何代码）" +
      (a ? "。可能的原因之一：" + a : "") + "。");
  P(/^Failed: (.*)$/, (m, a) => "失败：" + t(a));
  P(/^(\d+) of (\d+) lines match$/, "$2 行中有 $1 行匹配");
  P(/^(\d+) rules$/, "$1 条规则");
  P(/^(\d+) hidden paths?$/, "$1 个隐藏路径");
  P(/^(\d+) engine-made director(?:y|ies)$/, "$1 个引擎生成的目录");
  P(/^(\d+) files?$/, "$1 个文件");
  P(/^(\d+) apks?$/, "$1 个 APK");
  P(/^timed out after (\d+)s\. It may still be running; reopen this pane to see the result$/, "$1 秒后超时。它可能仍在运行；重新打开此页面查看结果");
  P(/^(\d+) mounts?$/, "$1 个挂载");
  P(/^This module has (\d+) mount\(s\) of its own in the mount table, visible to a scanner$/, "此模块在挂载表中有 $1 个自己的挂载，扫描器可见");
  P(/^(\d+) file redirects? · (\d+) RRO overlay APKs?, all Prism, no mounts$/, "$1 个文件重定向 · $2 个 RRO 叠加层 APK，全部为 Prism，无挂载");
  P(/^other \((\d+) modules?\)$/, "其他（$1 个模块）");
  P(/^(other|\(other\)): (\d+)$/, (m, a, n) => (a === "other" ? "其他" : "（其他）") + "：" + n);
  P(/^Nothing saved by you\. The Suite hid (\d+) ROM paths? in place of a module's tmpfs:$/, "你没有保存任何条目。Suite 隐藏了 $1 个 ROM 路径，以代替模块的 tmpfs：");
  P(/^Stop hiding from the (app-zygote and platform pools|app-zygote pool|platform pool)\?$/, (m, a) =>
    "停止对" + { "app-zygote and platform pools": " app-zygote 和平台进程池",
                 "app-zygote pool": " app-zygote 进程池", "platform pool": "平台进程池" }[a] + "隐藏？");
  P(/^Stop hiding (.+)\?$/, "停止隐藏 $1？");
  P(/^Stop keeping (.+) visible\?$/, "不再让 $1 保持可见？");
  P(/^(Keep them visible|Serve it|Leave it off)\?$/, (m, a) => t(a) + "？");
  P(/^Saved, but Reload failed\. ?(.*)$/, (m, a) => "已保存，但重新加载失败。" + t(a));
  P(/^Hidden apps will see the (\d+) added file\(s\) zygote already maps, so their maps and their own reads agree\. Apps already running keep their view until they restart\.$/,
    "被隐藏的应用将看到 zygote 已映射的 $1 个新增文件，使它们的 maps 与自身读取结果一致。已在运行的应用在重启前保持原来的视图。");
  P(/^Deletes \/data\/adb\/modules\/(\S+)\/skip_mount and reloads, so its files are served\. If the module's own bootloop guard wrote that marker, the problem it stopped can come back\.$/,
    "删除 /data/adb/modules/$1/skip_mount 并重新加载，使它的文件得到提供。如果该标记是模块自己的防卡开机机制写入的，它所阻止的问题可能会再次出现。");
  P(/^(\d+) path\(s\) (added|removed)$/, (m, n, v) => (v === "added" ? "已添加 " : "已移除 ") + n + " 个路径");
  P(/^removed \/data\/adb\/modules\/(\S+)\/skip_mount$/, "已删除 /data/adb/modules/$1/skip_mount");
  P(/^(\d+) system APKs? changed; apps over them can force-close until then$/, "$1 个系统 APK 已更改；在此之前，基于它们的应用可能会强制关闭");
  P(/^(\d+) module updates? staged$/, "$1 个模块更新待生效");
  P(/^(\d+) my_\* files? wait for the boot pass$/, "$1 个 my_* 文件等待开机处理");
  P(/^(\d+) findings? in Checks finish at reboot$/, "检查中的 $1 项发现在重启后完成");
  P(/^(\d+) module mounts? left alone$/, "$1 个模块挂载未接管");
  P(/^none of ours · (\d+) left alone$/, "没有我们的 · $1 个未接管");
  P(/^safety check: (.*)$/, (m, a) => "安全检查：" + a);
  P(/^(?:It covers (\d+) apps? right now\. )?Every app it covers that is not also on your own hide list sees your injected files again the moment it next looks\.$/,
    (m, n) => (n ? "它当前覆盖 " + n + " 个应用。" : "") + "它覆盖的每个应用，只要不在你自己的隐藏列表中，下次查看时都会重新看到你注入的文件。");
  P(/^Every file your modules add outside my_\* partitions disappears .* a reboot restores all of it\. (?:The (\d+) paths? you hid in Hiding → Hidden paths becomes? visible to every app until you tap Reload\.|(Any path you hid in Hiding → Hidden paths becomes visible to every app until you tap Reload\.))$/,
    (m, n, any) => CLEAR_ZH + "\n\n" + (n ? "你在 隐藏 → 隐藏路径 中隐藏的 " + n + " 个路径" : "你在 隐藏 → 隐藏路径 中隐藏的路径") +
      "在你点击重新加载之前会对所有应用可见。");
  P(/^Rules cleared \(kept (\d+) my_\* rule\(s\) until the next boot\), but the hide list could not be re-applied: those apps are not hidden$/,
    "规则已清除（保留 $1 条 my_* 规则到下次开机），但无法重新应用隐藏列表：这些应用没有被隐藏");
  P(/^Taken over · (\d+)$/, "已接管 · $1");
  P(/^(\d+) taken over$/, "已接管 $1");
  P(/^Removed (\S+) from the list$/, "已将 $1 移出列表");
  P(/^Removed (\S+) from the list · reboot to finish$/, "已将 $1 移出列表 · 重启后完成");
  P(/^Removed (.+)\. Apps already running keep their view until they restart\.$/, "已移除 $1。正在运行的应用在重启前保持原样。");
  P(/^Removed (.+)$/, "已移除 $1");
  P(/^Could not undo\. (.+)$/, (m, a) => "无法撤销。" + t(a));
  P(/^(\d+) unserved$/, "未提供 $1");
  P(/^Scan did not run: (.*)$/, (m, a) => "扫描未运行：" + t(a));
  P(/^Found · (\d+)$/, "已找到 · $1");
  P(/^(\d+) candidate\(s\) found$/, "找到 $1 个候选");
  P(/^Could not re-arm the guard; it is still parked\. ?(.*)$/, (m, a) => "无法重新启用保护；Suite 仍处于停用状态。" + t(a));
  P(/^Left out: (.+)$/, (m, a) => "已略去：" + a);
  P(/^Shortened: (.+)$/, (m, a) => "已截短：" + a);
  P(/^Remove (.+), the rule hiding this app$/, "移除隐藏此应用的规则 $1");
  P(/^(\S+) ships this file, so the one from (\S+) is not used(.*)$/, (m, a, b, c) =>
    a + " 自带此文件，因此不使用 " + b + " 的文件" + c);
  P(/^also covered by (.+)$/, "也被 $1 覆盖");
  P(/^Hidden apps · (\d+)(?: of (\d+) · (\d+) to apply)?$/, (m, a, b, c) =>
    "已隐藏的应用 · " + a + (b ? " / " + b + " · " + c + " 个待应用" : ""));
  P(/^via (\S+)$/, "来自 $1");
  P(/^pattern refused: (.*)$/, "通配符被拒绝：$1");
  P(/^could not resolve: (.*)$/, "无法解析：$1");
  P(/^KernelSU is set to “Umount modules” for (\d+) apps?, but NoMount isn’t hiding from (it|them)\.$/,
    (m, n, who) => "KernelSU 对 " + n + " 个应用设置了“卸载模块”，但 NoMount 没有对" + (who === "it" ? "它" : "它们") + "隐藏。");
  P(/^Add these (\d+) apps$/, "添加这 $1 个应用");
  P(/^Hide from these (\d+) apps\?$/, "对这 $1 个应用隐藏？");
  P(/^Hide from (\S+)\?$/, "对 $1 隐藏？");
  P(/^Hide all (\d+)$/, "全部隐藏（$1 个）");
  P(/^Each one is added to your hide list, the same as Hide from app\. They see the stock ROM, so your module changes don't apply inside them\.( .*)?$/,
    (m, list) => "每个应用都会加入你的隐藏列表，与“对应用隐藏”相同。它们会看到原厂 ROM，所以你的模块改动在它们内部不生效。" +
      (list ? "\n\n" + list.trim().split(" ").join("\n") : ""));
  P(/^(\S+) is hidden$/, "$1 已隐藏");
  P(/^Shown until reboot · (\d+)$/, "显示到重启 · $1");
  P(/^(\S+) is shown until reboot$/, "$1 已显示，重启后恢复隐藏");
  P(/^Show your modules to (\S+) until reboot\?$/, "在重启前让 $1 看到你的模块？");
  P(/^Use this to test whether hiding is what breaks the app\. It sees everything the Suite serves until the phone restarts or you tap Hide again\. Not for a banking app: it can remember what it saw\.( KernelSU still unmounts modules for this app\.)?( Which other apps share its app ID could not be checked\. They are shown too\.)?(?: These share its app ID and are shown too: (.+))?$/,
    (m, k, unk, same) => "用于测试应用出问题是否由隐藏引起。在手机重启或你点按“重新隐藏”之前，它会看到 Suite 提供的全部内容。\n\n" +
      "不要用于银行应用：它可能记住看到的内容。" + (k ? "\n\nKernelSU 仍会对此应用卸载模块。" : "") +
      (unk ? "\n\n无法检查还有哪些应用与它共用应用 ID。它们也会看到。" : "") +
      (same ? "\n\n以下应用与它共用应用 ID，也会看到：" + same : ""));
  P(/^(\d+) apps are hidden$/, "$1 个应用已隐藏");
  P(/^They now see the stock ROM, so your module changes don't apply inside them\. Any that are open keep what they already saw until they restart\.( .*)?$/,
    (m, list) => "它们现在看到的是原厂 ROM，所以你的模块改动在它们内部不生效。正在运行的应用在重启之前会保留已经看到的内容。" +
      (list ? "\n\n" + list.trim().split(" ").join("\n") : ""));
  P(/^Could not restart: (.*)$/, "无法重启：$1");
  P(/^(\d+) apps? match · type to filter$/, "$1 个应用匹配 · 输入以筛选");
  P(/^Could not be checked · (\d+)$/, "无法检查 · $1");
  P(/^Waiting · (\d+)$/, "等待中 · $1");
  P(/^(\d+) apps? · type to filter$/, "$1 个应用 · 输入以筛选");
  P(/^(\d+) of (\d+) apps listed, not followed\.(.*)$/, (m, a, b, r) => b + " 个应用中有 " + a + " 个在列表中，未跟随。" + t(r));
  P(/^Hiding from (\d+) of (\d+) apps\.(.*)$/, (m, a, b, r) => "正在对 " + b + " 个应用中的 " + a + " 个隐藏。" + t(r));
  P(/^(\d+) of (\d+) apps listed, (\d+) hidden right now\.(.*)$/, (m, a, b, c, r) =>
    b + " 个应用中有 " + a + " 个在列表中，当前隐藏 " + c + " 个。" + t(r));
  P(/^(.*?) ?⚠ Global umount-by-default is on: add apps under Hidden apps instead of following\.$/, (m, a) => (a ? t(a) + " " : "") + "⚠ 全局默认卸载已开启：请在“已隐藏的应用”中逐个添加，不要使用跟随。");
  P(/^(\d+) candidate\(s\)(.*)$/, (m, n, r) => n + " 个候选" + candNote(r));
  P(/^Hidden from (\d+) app\(s\)$/, "已对 $1 个应用隐藏");
  P(/^Hidden from (\d+) app\(s\), but this kernel refused the isolated-app setting$/, "已对 $1 个应用隐藏，但此内核拒绝了隔离应用设置");
  P(/^· last checked before this boot( · re-checking…)?$/, (m, a) => "· 上次检查在本次开机前" + (a ? " · 正在重新检查…" : ""));
  P(/^No new candidates(.*)$/, (m, r) => "没有新的候选" + candNote(r));
  P(/^No known detector found\. Banking apps often do not show up here: add yours by name(.*)$/, (m, r) =>
    "没有发现已知的检测应用。银行应用往往不会出现在这里：请按名称添加" + candNote(r));
  P(/^Hide (\d+) selected$/, "隐藏选中的 $1 个");
  P(/^Candidates · (\d+)$/, "候选 · $1");
  P(/^(\d+) name\(s\) rejected by the name check$/, "$1 个名称未通过名称检查");
  P(/^(\d+) hidden, (\d+) failed(?:, (\d+) rejected by the name check)?$/, (m, a, b, c) =>
    "已隐藏 " + a + " 个，失败 " + b + " 个" + (c ? "，" + c + " 个未通过名称检查" : ""));
  P(/^The hide run did not finish: (\d+) hidden, (\d+) not(?:, (\d+) rejected by the name check)?$/, (m, a, b, c) =>
    "隐藏操作没有完成：已隐藏 " + a + " 个，未隐藏 " + b + " 个" + (c ? "，" + c + " 个未通过名称检查" : ""));
  P(/^(\d+) app\(s\) hidden$/, "已隐藏 $1 个应用");
  P(/^(.+) unhidden$/, "$1 已取消隐藏");
  P(/^Something went wrong reading the device\. Press refresh to try again\. ?(.*)$/, (m, a) => "读取设备时出错。请按刷新重试。" + a);
  P(/^engine v(\S+)(?: \((.+)\))?$/, (m, v, b) => "引擎 v" + v + (b ? " (" + b + ")" : ""));
  P(/^engine (\S+), this Suite has (\S+)$/, "引擎 $1，此 Suite 为 $2");
  P(/^(\S+) staged, reboot to activate$/, "$1 已暂存，重启后生效");
  P(/^(\S+) build$/, "$1 构建");
  P(/^(\S+) is installed but not live yet: its files are in modules_update and swap in on the next reboot\. This page, and everything it reports, is still (\S+)\.$/,
    "$1 已安装但尚未生效：它的文件在 modules_update 中，下次重启时替换。此页面及其报告的一切仍属于 $2。");
  P(/^Suite (\S+) · (.+)\. Two independent numbers: the engine runs in the kernel, the Suite is this module\.$/,
    (m, s, e) => "Suite " + s + " · " + t(e) + "。两个独立的版本号：引擎在内核中，Suite 是这个模块。");

  function candNote(r) {
    return r.replace(" (by manifest only; the detector name list was unavailable)", "（仅依据清单；检测器名称列表不可用）")
      .replace(" (from the last scan; this one could not list packages)", "（来自上次扫描；本次无法列出包）");
  }

  H(/^From: <b>([^<>]*)<\/b>$/, (m, a) => "来自：<b>" + owners(a) + "</b>");
  H(/^(\d+|\?)<small>engine down · (\d+) planned<\/small>$/, "$1<small>引擎离线 · 计划 $2 个</small>");
  H(/^(\d+|\?)<small>paused · (\d+) planned<\/small>$/, "$1<small>已暂停 · 计划 $2 个</small>");
  H(/^(\d+)<small>of (\d+) live · ([^<>]*)<\/small>$/, (m, a, b, r) =>
    a + "<small>/ " + b + " 已生效 · " + r.split(" · ").map(t).join(" · ") + "</small>");
  H(/^([^<>]*) Open <b>Checks<\/b>: it names each one, who caused it, and what you can do about it\.$/,
    "$1 请打开<b>检查</b>：它会列出每一项、由谁造成，以及你能怎么处理。");
  H(/^([^<>]*) Open <b>Checks<\/b>\.$/, "$1 请打开<b>检查</b>。");
  H(/^Injections and RRO overlays are both Prism \(<b>no overlayfs<\/b>, no tmpfs\)( and su is sucompat)?\. Root and apps see the <b>same<\/b> mount table, so there is no gap to flag\.(?: Mount readings from the check ([^<>]*?)\.)?(.*)$/,
    function (m, su, age, tail) {
      const rest = howTail(norm(tail));
      if (rest === null) return null;
      return "注入和 RRO 叠加层都由 Prism 提供（<b>没有 overlayfs</b>，没有 tmpfs）" + (su ? "，su 为 sucompat" : "") +
        "。root 和应用看到的是<b>同一张</b>挂载表，所以没有差异需要标记。" +
        (age ? "挂载读数来自" + t(age) + "的检查。" : "") + rest;
    });

  function howTail(s) {
    if (!s) return "";
    let m = s.match(/^The exception is <code>my_\*<\/code>: served by a real bind unless the <code>my_hookless<\/code> trial is on, so apps reading <code>mountinfo<\/code> see (them|it)\. Default here, nothing broken\.$/);
    if (m) return "例外是 <code>my_*</code>：除非开启 <code>my_hookless</code> 试验，否则它由真实 bind 挂载提供，所以读取 <code>mountinfo</code> 的应用能看到" + them(m[1]) + "。这是默认行为，没有任何问题。";
    m = s.match(/^What is left is a hook framework's own bind, which NoMount never takes over: a broken hook fails at the next app install, not at boot\. Apps can see (them|it)\.$/);
    if (m) return "剩下的是 hook 框架自己的 bind 挂载，<code>absorb</code> 永远不会接管它：hook 损坏只会在下次安装应用时出问题，而不是在开机时。应用能看到" + them(m[1]) + "。";
    return null;
  }

  const TOLD = /^(.*) Also readable by a scanner, whatever the mount table says: ([^<>]*)\.$/;
  function told(k, inner) {
    const m = k.match(TOLD);
    if (!m) return null;
    const head = inner(m[1]);
    if (head === null) return null;
    return head + " 无论挂载表如何，扫描器也能读到：" + m[2].split(", ").map(t).join("，") + "。";
  }

  function apply(list, k) {
    for (let i = 0; i < list.length; i++) {
      const m = k.match(list[i][0]);
      if (!m) continue;
      const to = list[i][1];
      const v = typeof to === "function" ? to.apply(null, m) : k.replace(list[i][0], to);
      if (v !== null) return v;
    }
    return null;
  }

  function tr(s) {
    const k = norm(s);
    if (!k || !/[A-Za-z]/.test(k)) return null;
    if (has.call(ZH, k)) return ZH[k];
    const v = apply(RE, k) || told(k, tr);
    if (v !== null) return v;
    const parts = k.split(" · ");
    if (parts.length > 1) {
      const out = parts.map(function (p) { return tr(p); });
      if (out.some(function (x) { return x !== null; })) {
        return out.map(function (x, i) { return x === null ? parts[i] : x; }).join(" · ");
      }
    }
    return null;
  }
  function trHtml(k) {
    if (has.call(ZH_HTML, k)) return ZH_HTML[k];
    return apply(RE_HTML, k) || told(k, function (h) { return trHtml(h) || tr(h); });
  }

  const SKIP = "script, style, pre, code, textarea, input, svg, .mono, .ab-path, .pn, .pu, .bn, .apk, .mname, .mid, .usn, .kgn, .rmname:not(.rmother), .ev, [translate=no]";
  const INLINE = { B: 1, CODE: 1, I: 1, EM: 1, STRONG: 1, BR: 1, SMALL: 1 };
  const ATTRS = ["title", "placeholder", "aria-label"];

  const DONE = new WeakMap();
  function trNode(n) {
    const v = n.nodeValue;
    if (DONE.get(n) === v) return;
    const out = tr(v);
    if (out === null) return;
    n.nodeValue = v.match(/^\s*/)[0] + out + v.match(/\s*$/)[0];
    DONE.set(n, n.nodeValue);
  }
  function trAttrs(el) {
    for (let i = 0; i < ATTRS.length; i++) {
      const v = el.getAttribute(ATTRS[i]);
      if (!v) continue;
      const out = tr(v);
      if (out !== null) el.setAttribute(ATTRS[i], out);
    }
  }
  function trElement(el) {
    if (!el.firstElementChild) return false;
    for (let c = el.firstElementChild; c; c = c.nextElementSibling) {
      if (!INLINE[c.tagName]) return false;
    }
    const out = trHtml(norm(el.innerHTML));
    if (out === null) return false;
    el.innerHTML = out;
    return true;
  }
  function walk(n) {
    if (n.nodeType === 3) { trNode(n); return; }
    if (n.nodeType !== 1) return;
    if (n instanceof HTMLInputElement) { trAttrs(n); return; }
    if (n.matches(SKIP)) return;
    trAttrs(n);
    if (trElement(n)) return;
    for (let c = n.firstChild; c; c = c.nextSibling) walk(c);
  }
  function skipped(n) {
    const el = n.nodeType === 1 ? n : n.parentElement;
    return !el || !!el.closest(SKIP);
  }

  if (langActive() === "zh") {
    document.documentElement.lang = "zh-CN";
    walk(document.body);
    new MutationObserver(function (muts) {
      muts.forEach(function (m) {
        if (skipped(m.target)) return;
        if (m.target.nodeType === 3) trNode(m.target);
        else if (m.attributeName) trAttrs(m.target);
        else if (!trElement(m.target)) m.addedNodes.forEach(walk);
      });
    }).observe(document.body, { childList: true, subtree: true, characterData: true,
                                attributes: true, attributeFilter: ATTRS });
  }
  syncLangSeg();
