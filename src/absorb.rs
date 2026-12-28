
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::nm::Nm;

const MOUNTINFO: &str = "/proc/self/mountinfo";
const MODULE_ROOT: &str = "/data/adb";
const FOREIGN_ROOT: &str = "/data";
pub const SKIP_FILE: &str = "/data/adb/nomount/absorb-skip.txt";
pub(crate) const SKIP_FILE_LEGACY: &str = "/data/adb/nomount/absorb-skip";
pub const ABSORBED_LIST: &str = "/data/adb/nomount/absorbed.list";
pub const ABSORBED_TMPFS_LIST: &str = "/data/adb/nomount/absorbed-tmpfs.list";
const ABSORBED_SEEN_LIST: &str = "/data/adb/nomount/absorbed-seen.list";
const TREE_SCAN_DEPTH: u32 = 16;
/// `off` keeps every automatic pass from taking over other modules' mounts. Absent is on.
pub(crate) const AUTO_FILE: &str = "/data/adb/nomount/absorb.conf";

/// Named instead of a file when the entry is one of BUILTIN_SKIPS.
pub(crate) const BUILTIN_LIST: &str = "the built-in list";
const BUILTIN_SKIPS: &[&str] = &[
    "/apex/com.android.art/bin/dex2oat",
    "/apex/com.android.runtime/bin/dex2oat",
    "/system/bin/dex2oat", // pre-apex layout
    "/system/bin/app_process",
];

pub(crate) fn parse_auto(body: &str) -> Option<bool> {
    match crate::statefile::list_entries(body)[..] {
        [] | ["on"] => Some(true),
        ["off"] => Some(false),
        _ => None,
    }
}

/// Whether the automatic passes take over other modules' mounts. Like the opt-out list, a
/// setting that cannot be read is an error, never the default.
pub(crate) fn auto_takeover() -> Result<bool> {
    let body = match fs::read_to_string(AUTO_FILE) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e).with_context(|| format!("read {AUTO_FILE}")),
    };
    parse_auto(&body).with_context(|| format!("{AUTO_FILE} holds neither on nor off"))
}

/// Which mounts stay because of the switch, absorb-skip.txt or a built-in hook path.
pub(crate) struct Kept {
    pub off: bool,
    skips: Vec<String>,
    hookers: HashSet<String>,
    /// Mounts over an app's APK stay: see APP_MOUNT_LEFT.
    apps: bool,
}

impl Kept {
    pub(crate) fn read(rows: &[MountRow], roots: &HashMap<String, PathBuf>) -> Self {
        let (skips, _, _) = skip_list();
        let hookers = hooking_modules(rows, roots, &skips);
        let apps = rows.iter().any(|r| is_app_apk(&r.target))
            && Nm::new().app_rules_unsafe() == Some(true);
        Self { off: !auto_takeover().unwrap_or(true), skips, hookers, apps }
    }

    /// Left because of the engine, not by a setting.
    pub(crate) fn for_engine(&self, target: &Path) -> bool {
        self.apps && is_app_apk(target)
    }

    pub(crate) fn covers(&self, src: &Path, target: &Path) -> bool {
        self.off
            || self.for_engine(target)
            || is_skipped(src, target, &self.skips)
            || module_dir_of(src)
                .and_then(|d| Some(self.hookers.contains(d.file_name()?.to_str()?)))
                .unwrap_or(false)
    }
}

/// Modules with a mount on a built-in hook path, and modules a path in absorb-skip.txt covers.
pub(crate) fn left_by_path() -> (HashSet<String>, HashSet<String>) {
    let rows = read_mountinfo(MOUNTINFO).unwrap_or_default();
    let roots = fs_roots(&rows);
    let builtin: Vec<String> = BUILTIN_SKIPS.iter().map(|s| (*s).to_string()).collect();
    let (skips, _, _) = skip_list();
    (hooking_modules(&rows, &roots, &builtin), hooking_modules(&rows, &roots, &skips))
}

/// The boot pass with the switch off: nothing recorded is served again, so each module's own
/// mount shows. A hide taken from whiteouts.txt goes back there.
pub(crate) fn release_for_boot() {
    match read_absorbed_pairs() {
        Ok(p) if !p.is_empty() => {
            set_absorbed_pairs(&[]);
            println!("released {} absorbed rule(s): taking over other modules' mounts is off", p.len());
        }
        Ok(_) => {}
        Err(e) => eprintln!("nomount: could not read {ABSORBED_LIST} ({e}) - it stays as it is"),
    }
    match read_absorbed_tmpfs() {
        Ok(rows) if !rows.is_empty() => {
            let kept: Vec<TmpfsHide> =
                rows.into_iter().filter(|r| r.durable && !hand_back_durable(&r.target)).collect();
            set_absorbed_tmpfs(&kept);
        }
        Ok(_) => {}
        Err(e) => eprintln!("nomount: could not read {ABSORBED_TMPFS_LIST} ({e}) - it stays as it is"),
    }
    write_seen(&HashMap::new());
}

/// The opt-out list, and whether a file that exists could not be read.
///
/// The two must stay apart. Absorb unmounts and whiteouts, and neither has an in-session
/// undo, so a pass that cannot see the opt-out list must not proceed as though the list
/// were empty -- that is the one direction a wrong answer cannot be taken back. The
/// message alone was not enough: it printed and the pass absorbed anyway.
fn skip_list() -> (Vec<String>, &'static str, bool) {
    let mut entries: Vec<String> = BUILTIN_SKIPS.iter().map(|s| (*s).to_string()).collect();
    let mut from = BUILTIN_LIST;
    let mut unreadable = false;
    for f in [SKIP_FILE, SKIP_FILE_LEGACY] {
        match std::fs::read_to_string(f) {
            Ok(s) => {
                if from == BUILTIN_LIST {
                    from = f;
                }
                entries.extend(crate::statefile::list_entries(&s).into_iter().map(str::to_string));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                unreadable = true;
                eprintln!(
                    "nomount: could not read {f} ({e}) -- this pass is abandoned rather than \
                     absorbing as if you had opted nothing out; fix its permissions"
                );
            }
        }
    }
    entries.sort();
    entries.dedup();
    (entries, from, unreadable)
}

/// `zygisksu` by name too: the installer lists it, but that line can be edited away.
pub(crate) fn is_hook_framework(module_dir: &Path) -> bool {
    if module_dir.ends_with("zygisksu") || module_dir.join("zygisk").is_dir() {
        return true;
    }
    let Ok(bin) = fs::read_dir(module_dir.join("bin")) else {
        return false;
    };
    bin.filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().starts_with("zygisk"))
}

pub(crate) fn module_dir_of(src: &Path) -> Option<PathBuf> {
    let s = src.to_string_lossy();
    let rest = s.split("/modules/").nth(1)?;
    let id = rest.split('/').next()?;
    if id.is_empty() {
        return None;
    }
    Some(PathBuf::from("/data/adb/modules").join(id))
}

fn hooking_modules(rows: &[MountRow], roots: &HashMap<String, PathBuf>, skips: &[String]) -> HashSet<String> {
    let mut ids = HashSet::new();
    for r in rows {
        let Some(src) = source_of(r, roots) else { continue };
        let Some(dir) = module_dir_of(&src) else { continue };
        let hooks_a_path = skips.iter().any(|k| {
            k.starts_with('/') && r.target.to_string_lossy().starts_with(k.as_str())
        });
        if hooks_a_path || is_hook_framework(&dir) {
            if let Some(id) = dir.file_name() {
                ids.insert(id.to_string_lossy().into_owned());
            }
        }
    }
    ids
}

pub enum Declined {
    Framework(String),
    HooksElsewhere(String),
    Listed(&'static str),
    MustBind,
}

/// The live rule that keeps serving a path another module also mounts a file on.
#[derive(Debug, Clone, PartialEq)]
pub struct Shadow {
    pub by: String,
    pub own: String,
    pub at: PathBuf,
    pub serves: PathBuf,
}

pub enum Disposition {
    Absorb,
    Redundant,
    /// Another module ships this file, and its copy is the one served.
    Shadowed(Shadow),
    Declined(Declined),
    Leaking(&'static str),
}

pub struct Surveyed {
    pub target: PathBuf,
    pub source: PathBuf,
    pub disposition: Disposition,
}

pub(crate) fn declined_reason_with(
    src: &Path,
    target: &Path,
    skips: &[String],
    from: &'static str,
    hookers: &HashSet<String>,
) -> Option<Declined> {
    if let Some(d) = module_dir_of(src) {
        let id = d.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if is_hook_framework(&d) {
            return Some(Declined::Framework(id));
        }
        if hookers.contains(&id) {
            return Some(Declined::HooksElsewhere(id));
        }
    }
    let builtin = BUILTIN_SKIPS.iter().any(|s| is_skipped(src, target, &[(*s).to_string()]));
    let from = if builtin { BUILTIN_LIST } else { from };
    is_skipped(src, target, skips).then_some(Declined::Listed(from))
}

pub(crate) fn is_skipped(src: &Path, target: &Path, skips: &[String]) -> bool {
    if module_dir_of(src).is_some_and(|d| is_hook_framework(&d)) {
        return true;
    }
    let (s, t) = (src.to_string_lossy(), target.to_string_lossy());
    skips.iter().any(|k| {
        if k.starts_with('/') {
            t.starts_with(k.as_str())
        } else {
            s.contains(&format!("/modules/{k}/")) || payload_id(src) == Some(k.as_str())
        }
    })
}

#[derive(Debug, Clone)]
pub(crate) struct MountRow {
    pub id: String,
    pub parent: String,
    pub dev: String,
    pub root: String,
    pub target: PathBuf,
    pub fstype: String,
    pub source: String,
    /// The super options, the last field: an overlay's lowerdir/upperdir live here.
    pub superopts: String,
}

pub(crate) fn read_mountinfo(path: &str) -> std::io::Result<Vec<MountRow>> {
    Ok(parse_mountinfo_bytes(&std::fs::read(path)?))
}

pub(crate) fn parse_mountinfo_bytes(body: &[u8]) -> Vec<MountRow> {
    use std::os::unix::ffi::OsStringExt;
    let mut out = Vec::new();
    for line in body.split(|b| *b == b'\n') {
        let f: Vec<&[u8]> = line.split(|b| *b == b' ').collect();
        if f.len() < 5 {
            continue;
        }
        let Ok(dev) = std::str::from_utf8(f[2]) else { continue };
        let sep = f.iter().skip(6).position(|x| *x == b"-").map(|i| i + 6);
        let field = |k: usize| {
            sep.and_then(|i| f.get(i + k))
                .map(|t| String::from_utf8_lossy(t).into_owned())
                .unwrap_or_default()
        };
        let fstype = field(1);
        let source = field(2);
        let superopts = field(3);
        out.push(MountRow {
            id: String::from_utf8_lossy(f[0]).into_owned(),
            parent: String::from_utf8_lossy(f[1]).into_owned(),
            dev: dev.to_string(),
            root: String::from_utf8_lossy(&unescape_bytes(f[3])).into_owned(),
            target: PathBuf::from(std::ffi::OsString::from_vec(unescape_bytes(f[4]))),
            fstype,
            source,
            superopts,
        });
    }
    out
}

pub(crate) fn parse_mountinfo(body: &str) -> Vec<MountRow> {
    parse_mountinfo_bytes(body.as_bytes())
}

fn unescape_bytes(b: &[u8]) -> Vec<u8> {
    if !b.contains(&b'\\') {
        return b.to_vec();
    }
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 4])
                .ok()
                .and_then(|o| u8::from_str_radix(o, 8).ok())
            {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn unescape(s: &str) -> String {
    let out = unescape_bytes(s.as_bytes());
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

pub(crate) fn fs_roots(rows: &[MountRow]) -> HashMap<String, PathBuf> {
    let mut m: HashMap<String, PathBuf> = HashMap::new();
    for r in rows.iter().filter(|r| r.root == "/") {
        m.entry(r.dev.clone())
            .and_modify(|cur| {
                if r.target.as_os_str().len() < cur.as_os_str().len() {
                    *cur = r.target.clone();
                }
            })
            .or_insert_with(|| r.target.clone());
    }
    m
}

pub(crate) fn source_of(row: &MountRow, roots: &HashMap<String, PathBuf>) -> Option<PathBuf> {
    if row.root == "/" {
        return None;
    }
    let base = roots.get(&row.dev)?;
    let rel = row.root.trim_start_matches('/');
    Some(if base == Path::new("/") {
        PathBuf::from("/").join(rel)
    } else {
        base.join(rel)
    })
}

/// The operator's opt-in APK exclusion list, resolved once per process: resolving it
/// shells out to `pm`, and one absorb pass can touch many rules.
fn apk_scope_cached() -> &'static std::result::Result<Vec<u32>, String> {
    static S: std::sync::OnceLock<std::result::Result<Vec<u32>, String>> =
        std::sync::OnceLock::new();
    S.get_or_init(|| crate::blocklist::apk_scope().map_err(|e| e.to_string()))
}

/// Why a bind over an installed APK must stay mounted: add_rule refuses every APK while
/// apkscope is unresolvable, and nm refuses its scoped add on an engine without uid
/// scopes, so unmounting it would put the stock APK back.
fn apk_scope_blocks(target: &Path, engine: u32) -> Option<String> {
    let scope = apk_scope_cached().as_deref().map_err(String::as_str);
    apk_blocks(target.starts_with("/data/app/"), scope, engine)
}

fn apk_blocks(
    is_data_app: bool,
    scope: std::result::Result<&[u32], &str>,
    engine: u32,
) -> Option<String> {
    if !is_data_app {
        return None;
    }
    match scope {
        Err(e) => Some(format!(
            "{} could not be resolved ({e})",
            crate::blocklist::APKSCOPE_PATH
        )),
        Ok(deny) if !deny.is_empty() && engine < crate::nm::caps::UID_SCOPE => Some(format!(
            "engine v{engine} has no per-rule uid scopes (v{}), which apkscope needs",
            crate::nm::caps::UID_SCOPE
        )),
        Ok(_) => None,
    }
}

/// Install an injection, scoped when the target is an APK and the operator opted in by
/// listing apps in apkscope. Everything else keeps the legacy unscoped shape, so the
/// RCU fast path is only given up where it was asked for.
///
/// A list we cannot resolve REFUSES the rule. Serving it unscoped would hand the patched
/// APK to the very app being hidden from, and silently -- the operator would believe the
/// exclusion held.
fn add_rule(nm: &Nm, target: &Path, source: &Path) -> bool {
    let r = if !is_app_apk(target) {
        nm.add(target, source)
    } else {
        match apk_scope_cached() {
            Ok(deny) if deny.is_empty() => nm.add(target, source),
            Ok(deny) => nm.add_scoped(target, source, deny),
            Err(why) => {
                eprintln!(
                    "nomount: absorb: not serving {} - {} could not be resolved ({why}); serving \
                     it unscoped would show the patched APK to the app you are hiding it from",
                    target.display(),
                    crate::blocklist::APKSCOPE_PATH
                );
                return false;
            }
        }
    };
    // The engine's reason ("needs 36, has 34") was dropped here, leaving only "not served".
    if let Err(e) = &r {
        eprintln!("nomount: absorb: could not serve {}: {e:#}", target.display());
    } else if is_app_apk(target) {
        if let Ok(deny) = apk_scope_cached() {
            note_scope(target, deny);
        }
    }
    r.is_ok()
}

pub(crate) fn is_app_apk(target: &Path) -> bool {
    if !target.starts_with("/data/app/") {
        return false;
    }
    let n = target.components().count();
    if n != 5 && n != 6 {
        return false;
    }
    target
        .file_name()
        .and_then(|f| f.to_str())
        .is_some_and(|f| f == "base.apk" || (f.starts_with("split_") && f.ends_with(".apk")))
}

pub(crate) fn is_absorbable(src: &Path, target: &Path) -> bool {
    src.starts_with(MODULE_ROOT)
        && (!target.starts_with(FOREIGN_ROOT) || is_app_apk(target))
        && target.components().count() > 1
}

pub struct Elsewhere {
    pub seen_in: String,
    pub pid: String,
    pub mount: Surveyed,
}

fn mnt_ns_of(pid: &str) -> Option<String> {
    fs::read_link(format!("/proc/{pid}/ns/mnt")).ok().map(|p| p.to_string_lossy().into_owned())
}

/// The processes whose mount namespace an app can end up in.
///
/// Only `zygote`/`zygote64` were surveyed, which misses every pre-forked descendant:
/// `webview_zygote` and `app_zygote` are started separately and hold their own view, and
/// the `usap` pool members are forked ahead of time. An unmount performed in zygote's
/// namespace does not reach a namespace that was already copied from it, so a leaked bind
/// can live on in an isolated WebView renderer while the survey reports nothing found.
///
/// Adding names is close to free: `survey_elsewhere` dedupes on the namespace inode, so a
/// process that shares one with something already surveyed costs a readlink and nothing
/// more. It is only the genuinely distinct namespaces that get walked.
const NAMESPACE_PROBE_NAMES: &[&str] = &[
    "zygote",
    "zygote64",
    "zygote32",
    "zygote64_32",
    // Android 17. nm_mount_filter.c's header is about this one: it runs in a COPY of
    // init's namespace, which still carries the hook framework's bind, so a single
    // isolated read of /proc/self/mountinfo there names the module that owns it.
    // Present on an OP15 running A17, and missed by a zygote64-only match.
    "zygote_next",
    "webview_zygote",
    "app_zygote",
    "usap32",
    "usap64",
];

fn namespace_probes() -> Vec<(String, String)> {
    let mut out = vec![("init".to_string(), "1".to_string())];
    let Ok(rd) = fs::read_dir("/proc") else { return out };
    for e in rd.filter_map(Result::ok) {
        let pid = e.file_name().to_string_lossy().into_owned();
        if !pid.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(format!("/proc/{pid}/cmdline")) else { continue };
        let name = raw.split('\0').next().unwrap_or("").trim();
        if NAMESPACE_PROBE_NAMES.contains(&name) {
            out.push((name.to_string(), pid));
        }
    }
    out
}

/// An Err when our own mount namespace, or our own survey, could not be read, so no other
/// namespace could be compared against it. That is not the same as "no foreign mounts", and
/// a caller that cannot tell them apart reports a clean posture it never established.
pub fn survey_elsewhere() -> Result<Vec<Elsewhere>> {
    let mine = mnt_ns_of("self").context(
        "our own mount namespace could not be read, so no other process's mount table could be \
         compared against it",
    )?;
    let live = engine_rules_for_survey()?;
    let ours: HashSet<(PathBuf, PathBuf)> = survey_with(MOUNTINFO, &live)?
        .into_iter()
        .map(|s| (s.target, s.source))
        .collect();

    let mut seen_ns: HashSet<String> = HashSet::from([mine]);
    let mut out = Vec::new();
    for (name, pid) in namespace_probes() {
        let Some(ns) = mnt_ns_of(&pid) else { continue };
        if !seen_ns.insert(ns) {
            continue;
        }
        let mut found = survey_with(&format!("/proc/{pid}/mountinfo"), &live).unwrap_or_default();
        leave_app_mounts(&mut found, app_rules_unsafe);
        for m in found {
            if !ours.contains(&(m.target.clone(), m.source.clone())) {
                out.push(Elsewhere {
                    seen_in: format!("{name} (pid {pid})"),
                    pid: pid.clone(),
                    mount: m,
                });
            }
        }
    }
    Ok(out)
}

#[derive(Default)]
pub(crate) struct Redundancy {
    live: HashMap<PathBuf, PathBuf>,
    aliases: Vec<(PathBuf, PathBuf)>,
}

const REDUNDANCY_FILE_BUDGET: usize = 5000;

pub(crate) fn live_injections(list: &str) -> HashMap<PathBuf, PathBuf> {
    crate::nm::parse_list(list)
        .into_iter()
        .filter(|r| r.uid == 0 && r.kind == crate::nm::LiveKind::Inject)
        .filter_map(|r| Some((r.target, r.source?)))
        .collect()
}

pub(crate) fn mount_aliases(rows: &[MountRow]) -> Vec<(PathBuf, PathBuf)> {
    let mut by_subtree: HashMap<(&str, &str), Vec<&PathBuf>> = HashMap::new();
    for r in rows {
        by_subtree.entry((r.dev.as_str(), r.root.as_str())).or_default().push(&r.target);
    }
    let mut out = Vec::new();
    for targets in by_subtree.values() {
        for a in targets {
            for b in targets {
                if a != b {
                    out.push(((*a).clone(), (*b).clone()));
                }
            }
        }
    }
    out
}

pub(crate) fn aliases_here() -> Vec<(PathBuf, PathBuf)> {
    mount_aliases(&read_mountinfo(MOUNTINFO).unwrap_or_default())
}

fn files_under(src: &Path) -> Option<Vec<PathBuf>> {
    fn walk(dir: &Path, prefix: &Path, out: &mut Vec<PathBuf>) -> Option<()> {
        for e in std::fs::read_dir(dir).ok()?.flatten() {
            if out.len() >= REDUNDANCY_FILE_BUDGET {
                return None;
            }
            let ft = e.file_type().ok()?;
            let rel = prefix.join(e.file_name());
            if ft.is_dir() {
                walk(&e.path(), &rel, out)?;
            } else {
                out.push(rel);
            }
        }
        Some(())
    }
    if !src.is_dir() {
        return src.exists().then(|| vec![PathBuf::new()]);
    }
    let mut out = Vec::new();
    walk(src, Path::new(""), &mut out)?;
    (!out.is_empty()).then_some(out)
}

impl Redundancy {
    pub(crate) fn new(list: &str, rows: &[MountRow]) -> Self {
        Self { live: live_injections(list), aliases: mount_aliases(rows) }
    }

    fn reachable(&self, target: &Path) -> Vec<PathBuf> {
        let mut out = vec![target.to_path_buf()];
        for (a, b) in &self.aliases {
            if let Ok(tail) = target.strip_prefix(a) {
                out.push(b.join(tail));
            }
        }
        out
    }

    pub(crate) fn covers(&self, src: &Path, target: &Path) -> bool {
        let Some(files) = files_under(src) else { return false };
        files.iter().all(|rel| {
            let want = if rel.as_os_str().is_empty() { src.to_path_buf() } else { src.join(rel) };
            self.reachable(target)
                .iter()
                .any(|t| self.live.get(&t.join(rel)).is_some_and(|s| *s == want))
        })
    }
}

/// The module that ships `src` as its own file for `target` and may serve it.
fn shipped_by(src: &Path, target: &Path, skip: &HashSet<String>) -> Option<String> {
    let dir = module_dir_of(src)?;
    let id = dir.file_name()?.to_str()?.to_string();
    (crate::mount::resolve_target_path(src.strip_prefix(&dir).ok()?).as_deref() == Some(target)
        && !skip.contains(&id)
        && src.exists()
        && crate::mount::module_enabled(&dir))
    .then_some(id)
}

/// The module `src` belongs to, when it is not `by`. A module may ship a base file and mount a
/// newer one, and a source outside the modules tree names no module.
pub(crate) fn other_module(src: &Path, by: &str) -> Option<String> {
    owning_module(src).filter(|id| id != by)
}

/// Files only: a directory bind is split into files later, if at all.
fn shadow_of(
    red: &Redundancy,
    src: &Path,
    target: &Path,
    shipped: impl Fn(&Path, &Path) -> Option<String>,
) -> Option<Shadow> {
    if src.is_dir() {
        return None;
    }
    red.reachable(target).into_iter().find_map(|at| {
        let serves = red.live.get(&at).filter(|s| s.as_path() != src)?;
        let by = shipped(serves, &at)?;
        Some(Shadow { own: other_module(src, &by)?, by, serves: serves.clone(), at })
    })
}

/// serve_mode refuses all of /data, but an installed APK is the one /data target absorb serves.
fn reserve_mode(target: &Path) -> crate::mount::Serve {
    if is_app_apk(target) {
        crate::mount::Serve::Inject
    } else {
        crate::mount::serve_mode(target)
    }
}

pub(crate) fn classify(
    src: &Path,
    target: &Path,
    skips: &[String],
    skip_src: &'static str,
    hookers: &HashSet<String>,
    red: &Redundancy,
) -> Option<Disposition> {
    let mode = reserve_mode(target);
    if !is_absorbable(src, target) {
        if !src.starts_with(MODULE_ROOT) {
            return matches!(mode, crate::mount::Serve::Inject | crate::mount::Serve::Bind)
                .then_some(Disposition::Leaking(
                    "source is outside /data/adb, so there is no module content to re-serve",
                ));
        }
        return Some(Disposition::Leaking(
            "target is on /data and is not an app APK, which absorb does not take over",
        ));
    }
    if let Some(d) = declined_reason_with(src, target, skips, skip_src, hookers) {
        return Some(Disposition::Declined(d));
    }
    if red.covers(src, target) {
        return Some(Disposition::Redundant);
    }
    Some(match mode {
        crate::mount::Serve::Inject => Disposition::Absorb,
        crate::mount::Serve::Bind => Disposition::Declined(Declined::MustBind),
        crate::mount::Serve::Refuse(why) => Disposition::Leaking(why),
    })
}

pub fn survey() -> Result<Vec<Surveyed>> {
    survey_of(MOUNTINFO)
}

pub fn survey_of(mountinfo: &str) -> Result<Vec<Surveyed>> {
    let mut out = survey_with(mountinfo, &engine_rules_for_survey()?)?;
    leave_app_mounts(&mut out, app_rules_unsafe);
    Ok(out)
}

/// Why a mount over an installed app's APK stays on an engine before `caps::SAFE_APP_DELETE`.
pub(crate) const APP_MOUNT_LEFT: &str = "left as a normal mount on purpose: with this engine, \
    updating or removing the app could damage /data. A kernel or module zip with engine 1.36.18 \
    lifts this";

/// An engine that does not say is taken as unsafe.
fn app_rules_unsafe() -> bool {
    Nm::new().app_rules_unsafe().unwrap_or(true)
}

fn leave_app_mounts(surveyed: &mut [Surveyed], app_rules_unsafe: impl FnOnce() -> bool) {
    let mut apps: Vec<&mut Surveyed> = surveyed
        .iter_mut()
        .filter(|s| is_app_apk(&s.target))
        .filter(|s| {
            matches!(
                s.disposition,
                Disposition::Absorb | Disposition::Redundant | Disposition::Shadowed(_)
            )
        })
        .collect();
    if !apps.is_empty() && app_rules_unsafe() {
        apps.iter_mut().for_each(|s| s.disposition = Disposition::Leaking(APP_MOUNT_LEFT));
    }
}

/// A failed list is not "no live rules": every bind would read as not yet served, and absorb
/// would pop and re-add content that is already live.
fn engine_rules_for_survey() -> Result<String> {
    Nm::new().list_retry().context(
        "the engine would not list its rules, so which module mounts it already serves could \
         not be told",
    )
}

fn survey_with(mountinfo: &str, live: &str) -> Result<Vec<Surveyed>> {
    let rows = read_mountinfo(mountinfo).with_context(|| format!("cannot read {mountinfo}"))?;
    let roots = fs_roots(&rows);
    let (skips, skip_src, _) = skip_list();
    let hookers = hooking_modules(&rows, &roots, &skips);
    let red = Redundancy::new(live, &rows);
    let not_served = crate::mount::load_blocklist();

    let mut out: Vec<Surveyed> = rows
        .iter()
        .filter_map(|r| {
            let src = source_of(r, &roots)?;
            if !src.starts_with(FOREIGN_ROOT) {
                return None;
            }
            if r.target.starts_with(MODULE_ROOT) {
                return None;
            }
            if r.target.starts_with(FOREIGN_ROOT) && !src.starts_with(MODULE_ROOT) {
                return None;
            }
            if r.target.components().count() <= 1 {
                return None;
            }
            let mut disposition = classify(&src, &r.target, &skips, skip_src, &hookers, &red)?;
            if matches!(disposition, Disposition::Absorb) {
                let by = |s: &Path, t: &Path| shipped_by(s, t, &not_served);
                if let Some(s) = shadow_of(&red, &src, &r.target, by) {
                    disposition = Disposition::Shadowed(s);
                }
            }
            Some(Surveyed { target: r.target.clone(), source: src, disposition })
        })
        .collect();
    out.sort_by_key(|s| std::cmp::Reverse(s.target.components().count()));
    Ok(out)
}

pub struct Candidate {
    pub target: PathBuf,
    pub source: PathBuf,
    pub redundant: bool,
    pub shadow: Option<Shadow>,
}

fn foreign_mount(r: &MountRow) -> bool {
    r.target.components().count() > 1
        && ((r.root != "/" && Path::new(&r.root) != r.target)
            || is_loop_dev(&r.dev)
            || r.fstype == "tmpfs")
}

fn foreign_ancestor(rows: &[MountRow], at: &Path) -> Option<PathBuf> {
    rows.iter()
        .find(|r| r.target != at && at.starts_with(&r.target) && foreign_mount(r))
        .map(|r| r.target.clone())
}

fn mounted_inside(rows: &[MountRow], target: &Path) -> Option<PathBuf> {
    let here: HashSet<&str> =
        rows.iter().filter(|r| r.target == target).map(|r| r.id.as_str()).collect();
    if here.is_empty() {
        return None;
    }
    let parent_of: HashMap<&str, &str> =
        rows.iter().map(|r| (r.id.as_str(), r.parent.as_str())).collect();
    rows.iter()
        .filter(|r| r.target != target)
        .find(|r| {
            let mut p = r.parent.as_str();
            for _ in 0..rows.len() {
                if here.contains(p) {
                    return true;
                }
                match parent_of.get(p) {
                    Some(&next) if next != p => p = next,
                    _ => return false,
                }
            }
            false
        })
        .map(|r| r.target.clone())
}

enum Hold {
    Unread,
    Above(PathBuf),
    Stacked(usize),
    Covered(PathBuf),
    Inside(PathBuf),
}

impl Hold {
    fn why(&self) -> String {
        match self {
            Hold::Unread => "the mount table cannot be read, so absorb cannot tell what the rule \
                             would resolve through"
                .to_string(),
            Hold::Above(a) => format!(
                "{} is mounted above it, so the rule would resolve through that mount and \
                 attach to the mounted tree instead of the ROM",
                a.display()
            ),
            Hold::Stacked(n) => format!(
                "{n} mount(s) on that path are not all binds this pass absorbs, and an unmount \
                 pops whichever is on top, so it would take down a mount absorb does not own or \
                 uncover one it cannot serve"
            ),
            Hold::Covered(top) => format!(
                "{} is mounted over it on the same path and takes the whole stack",
                top.display()
            ),
            Hold::Inside(b) => format!(
                "{} is mounted inside it, and unmounting it would take that mount down \
                 unserved",
                b.display()
            ),
        }
    }
}

fn unmounts_needed(
    rows: &[MountRow],
    target: &Path,
    source: &Path,
    served_at: &Path,
    binds: &HashSet<(PathBuf, PathBuf)>,
) -> Result<usize, Hold> {
    if let Some(a) = foreign_ancestor(rows, served_at) {
        return Err(Hold::Above(a));
    }
    let roots = fs_roots(rows);
    let here: Vec<&MountRow> = rows.iter().filter(|r| r.target == target).collect();
    let Some(top) = here.iter().find(|r| !here.iter().any(|o| o.parent == r.id)).or(here.last())
    else {
        return Ok(0);
    };
    let absorbed_here = |r: &MountRow| {
        source_of(r, &roots).is_some_and(|s| binds.contains(&(target.to_path_buf(), s)))
    };
    if !here.iter().all(|r| absorbed_here(r)) {
        return Err(Hold::Stacked(here.len()));
    }
    match source_of(top, &roots) {
        Some(s) if s != source => return Err(Hold::Covered(s)),
        _ => {}
    }
    match mounted_inside(rows, target) {
        Some(b) => Err(Hold::Inside(b)),
        None => Ok(here.len()),
    }
}

fn live_unmounts_needed(
    target: &Path,
    source: &Path,
    served_at: &Path,
    binds: &HashSet<(PathBuf, PathBuf)>,
) -> Result<usize, Hold> {
    match read_mountinfo(MOUNTINFO) {
        Ok(rows) => unmounts_needed(&rows, target, source, served_at, binds),
        Err(_) => Err(Hold::Unread),
    }
}

pub(crate) fn mounted_targets() -> Option<std::collections::HashSet<PathBuf>> {
    Some(read_mountinfo(MOUNTINFO).ok()?.into_iter().map(|r| r.target).collect())
}

/// Is every mount currently at `target` one the module system put there?
///
/// `Some(false)` means at least one is not, and `None` means the question could not be
/// answered -- neither is a licence to unmount. A source under /data/adb is a module tree
/// or the Suite's own state; anything else is the ROM's, or another tool's, and
/// MNT_DETACH on it is both silent and irreversible until reboot.
///
/// Returns the row count so a caller can pop a stack without over-popping: unmounting
/// "until it is gone" would take down whatever a concurrent mount put there in between.
/// Pop at most `pops` mounts from `target`, re-proving ownership before each one.
///
/// `pops` is counted from a single mountinfo read and was then replayed blind. Anything
/// that mounted on the path in between -- another module's service.sh running alongside
/// the post-boot pass, or ksud's own mounting -- was taken down by the surplus, having
/// never been validated, and `MNT_DETACH` is not reversible. So the count is treated as a
/// ceiling and each pop is re-checked instead of trusted.
///
/// The re-check is "the module system owns everything here", which is weaker than the
/// per-candidate proof `live_unmounts_needed` made of the original rows: it will still
/// stop a ROM or third-party mount being detached, but not a DIFFERENT module's bind that
/// appeared in the same instant. Closing that would mean carrying the candidate set down
/// here, and the window is one mountinfo read wide.
pub(crate) fn pop_owned(target: &Path, pops: usize) -> usize {
    pop_owned_with(target, pops, false)
}

/// `rom_tmpfs`: also own a bare tmpfs on a ROM path. Its root is "/", so source_of() can
/// never place it under /data/adb, and the takeover built for exactly that mount always
/// refused it -- the tmpfs stayed in every app's mountinfo.
fn pop_owned_with(target: &Path, pops: usize, rom_tmpfs: bool) -> usize {
    let mut done = 0;
    for _ in 0..pops {
        if !still_mounted(target) {
            break;
        }
        let owned = read_mountinfo(MOUNTINFO)
            .ok()
            .and_then(|rows| ownership_of_with(&rows, target, rom_tmpfs));
        if owned.map(|(ours, _)| ours) != Some(true) {
            eprintln!(
                "nomount: {} now carries a mount the module system did not make (or the \
                 mount table could not be read); stopping rather than detaching it",
                target.display()
            );
            break;
        }
        if !umount_detach(target) {
            break;
        }
        done += 1;
    }
    done
}

pub(crate) fn mounts_here_are_ours(target: &Path) -> Option<(bool, usize)> {
    ownership_of(&read_mountinfo(MOUNTINFO).ok()?, target)
}

fn ownership_of(rows: &[MountRow], target: &Path) -> Option<(bool, usize)> {
    ownership_of_with(rows, target, false)
}

fn ownership_of_with(rows: &[MountRow], target: &Path, rom_tmpfs: bool) -> Option<(bool, usize)> {
    let roots = fs_roots(rows);
    let here: Vec<&MountRow> = rows.iter().filter(|r| r.target == target).collect();
    if here.is_empty() {
        return None;
    }
    // Every row, not just the top one: popping the stack reaches all of them.
    let ours = here.iter().all(|r| {
        source_of(r, &roots).is_some_and(|s| s.starts_with("/data/adb"))
            || (rom_tmpfs && r.fstype == "tmpfs" && on_rom_path(&r.target.to_string_lossy()))
    });
    Some((ours, here.len()))
}

#[derive(Debug, PartialEq, Eq)]
enum TmpfsClear {
    Cleared,
    /// The module's tmpfs has files in it now: absorb judges it, as it would a new one.
    Kept,
    Failed,
}

/// The boot half of the ROM-tmpfs takeover: a module re-made its tmpfs before this pass, so
/// clear it the way absorb would rather than refusing it as somebody else's mount. Only an
/// empty one, as absorb_rom_tmpfs requires: popping one with files detached what the module
/// serves there and whiteouted the directory over it.
fn clear_rom_tmpfs(mounted: &HashSet<PathBuf>, t: &Path) -> TmpfsClear {
    if still_mounted(t) {
        if let Some((true, n)) = read_mountinfo(MOUNTINFO)
            .ok()
            .and_then(|rows| ownership_of_with(&rows, t, true))
        {
            if dir_is_empty(t) == Some(false) {
                println!(
                    "nomount: leaving the tmpfs over {} for absorb: it has files in it now",
                    t.display()
                );
                return TmpfsClear::Kept;
            }
            pop_owned_with(t, n, true);
            if still_mounted(t) {
                eprintln!("nomount: {} kept its tmpfs after the unmount", t.display());
                return TmpfsClear::Failed;
            }
        }
    }
    if crate::mount::unmount_before_serving(mounted, t) {
        TmpfsClear::Cleared
    } else {
        TmpfsClear::Failed
    }
}

pub fn absorbed_pairs() -> Vec<(PathBuf, PathBuf)> {
    read_absorbed_pairs().unwrap_or_default()
}

/// How many recorded binds came from this module.
pub(crate) fn absorbed_from(id: &str) -> usize {
    let on = |i: &str| i == id;
    absorbed_pairs().iter().filter(|(_, s)| serving_module(s, on).as_deref() == Some(id)).count()
}

/// Module id -> how many of its own mounts absorb serves instead.
pub(crate) fn absorbed_by_module() -> std::collections::BTreeMap<String, usize> {
    let mut by = std::collections::BTreeMap::new();
    for (_, s) in absorbed_pairs() {
        if let Some(id) = serving_module(&s, module_on_disk) {
            *by.entry(id).or_insert(0) += 1;
        }
    }
    by
}

pub fn read_absorbed_pairs() -> std::io::Result<Vec<(PathBuf, PathBuf)>> {
    match fs::read_to_string(ABSORBED_LIST) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
        Ok(s) => Ok(parse_absorbed_pairs(&s)),
    }
}

fn parse_absorbed_pairs(body: &str) -> Vec<(PathBuf, PathBuf)> {
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('\t'))
        .map(|(t, src)| (PathBuf::from(t), PathBuf::from(src)))
        .collect()
}

fn owning_module(src: &Path) -> Option<String> {
    let s = src.to_string_lossy();
    for base in ["/data/adb/modules/", "/data/adb/modules_update/"] {
        if let Some(rest) = s.strip_prefix(base) {
            let id = rest.split('/').next().unwrap_or("");
            if !id.is_empty() {
                return Some(id.to_string());
            }
        }
    }
    None
}

/// The id a payload outside the modules tree is named after: rvb keeps its APK at
/// /data/adb/rvhc/<module id>.apk.
fn payload_id(src: &Path) -> Option<&str> {
    if !src.starts_with("/data/adb") || owning_module(src).is_some() {
        return None;
    }
    src.file_stem()?.to_str()
}

/// The module whose disable switch covers this source.
fn serving_module(src: &Path, installed: impl Fn(&str) -> bool) -> Option<String> {
    owning_module(src).or_else(|| payload_id(src).filter(|id| installed(id)).map(str::to_string))
}

fn prune_absorbed_pairs(
    pairs: Vec<(PathBuf, PathBuf)>,
    module_live: impl Fn(&str) -> bool,
    src_exists: impl Fn(&Path) -> bool,
) -> (Vec<(PathBuf, PathBuf)>, Vec<String>) {
    let mut gone: Vec<String> = Vec::new();
    let kept = pairs
        .into_iter()
        .filter(|(_, src)| match owning_module(src) {
            Some(id) if !module_live(&id) => {
                if !gone.contains(&id) {
                    gone.push(id);
                }
                false
            }
            None if !src_exists(src) => {
                gone.push(format!("{} (source gone)", src.display()));
                false
            }
            _ => true,
        })
        .collect();
    (kept, gone)
}

/// Rows recorded before a module's own file took the path back, or by an older version.
fn drop_shadowed_rows(nm: &Nm) {
    let Ok(all) = read_absorbed_pairs() else { return };
    if all.is_empty() {
        return;
    }
    let Ok(list) = nm.list_retry() else { return };
    let red = Redundancy::new(&list, &read_mountinfo(MOUNTINFO).unwrap_or_default());
    let skip = crate::mount::load_blocklist();
    let before = all.len();
    let kept: Vec<_> = all
        .into_iter()
        .filter(|(t, s)| shadow_of(&red, s, t, |f, at| shipped_by(f, at, &skip)).is_none())
        .collect();
    if kept.len() != before {
        set_absorbed_pairs(&kept);
    }
}

fn prune_absorbed_record(early: bool) {
    let Ok(all) = read_absorbed_pairs() else { return };
    if all.is_empty() {
        return;
    }
    let (kept, gone) = prune_absorbed_pairs(all, module_on_disk, |p| early || p.exists());
    let (skips, _, _) = skip_list();
    let mut released: Vec<String> = Vec::new();
    let mut held: Vec<String> = Vec::new();
    let nm = Nm::new();
    let planned = crate::rulestate::read();
    let before = kept.len();
    let kept: Vec<(PathBuf, PathBuf)> = kept
        .into_iter()
        .filter(|(t, src)| {
            if !is_skipped(src, t, &skips) {
                return true;
            }
            // The module's own files serve it now: that rule is not absorb's to delete.
            if planned.contains_key(t) {
                return false;
            }
            if !early && !runtime_droppable(t, &[]) && rule_may_be_live(&nm, t) {
                held.push(t.display().to_string());
                return true;
            }
            // Keep the row unless the rule is really gone. The boot pass does not re-serve an
            // opted-out row, so finding nothing live here is the usual case.
            if !release_rule(&nm, t) {
                eprintln!(
                    "nomount: could not release {} - it stays live and recorded",
                    t.display()
                );
                return true;
            }
            released.push(t.display().to_string());
            false
        })
        .collect();
    if !released.is_empty() {
        println!(
            "released {} absorbed rule(s) now on the opt-out list: {}",
            released.len(),
            released.join(", ")
        );
    }
    if !held.is_empty() {
        println!(
            "held {} absorbed rule(s) now on the opt-out list: they are on a my_* partition and \
             the next boot releases them: {}",
            held.len(),
            held.join(", ")
        );
    }
    if !gone.is_empty() {
        println!(
            "dropped {} stale recorded row(s) (uninstalled module, or a source that no longer \
             exists): {}",
            gone.len(),
            gone.join(", ")
        );
    }
    if kept.len() != before || !gone.is_empty() {
        set_absorbed_pairs(&kept);
    }
}

/// Is a rule live at `t`? An unreadable list answers yes.
fn rule_may_be_live(nm: &Nm, t: &Path) -> bool {
    nm.list().map_or(true, |l| crate::nm::parse_list(&l).iter().any(|r| r.target == t))
}

/// Deleted, or nothing was live there to delete. del_any, because an absorbed APK rule is
/// scoped whenever apkscope is set and a plain del cannot match it.
fn release_rule(nm: &Nm, t: &Path) -> bool {
    if nm.del_any(t).is_ok() {
        return true;
    }
    !rule_may_be_live(nm, t)
}

/// When each recorded bind was last seen, kept apart from absorbed.list so an older Suite
/// still reads that file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Seen {
    /// Boot id the module's bind was last seen in.
    boot: String,
    /// Late passes since then that did not see it.
    misses: u32,
    /// Boot id of the last late pass that counted a miss, so a boot counts once.
    counted: String,
    /// The exclusion set absorb last served this APK with. None: not recorded.
    deny: Option<Vec<u32>>,
}

/// Late passes a recorded bind may go unseen before its rule and row are dropped.
const SEEN_MISSES_MAX: u32 = 2;

fn parse_seen(body: &str) -> HashMap<PathBuf, Seen> {
    body.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let mut f = l.split('\t');
            let t = f.next()?;
            let boot = f.next().unwrap_or_default().to_string();
            let misses = f.next().and_then(|m| m.parse().ok()).unwrap_or(0);
            let counted = f.next().unwrap_or_default().to_string();
            let deny = f.next().map(|d| d.split(',').filter_map(|n| n.parse().ok()).collect());
            Some((PathBuf::from(t), Seen { boot, misses, counted, deny }))
        })
        .collect()
}

fn seen_body(seen: &HashMap<PathBuf, Seen>) -> String {
    let mut rows: Vec<_> = seen.iter().collect();
    rows.sort_by(|a, b| a.0.cmp(b.0));
    let mut body = String::from(
        "# <target>\\t<boot id its bind was last seen>\\t<late passes since>\\t<last boot counted>\\t<appids excluded, - for none>\n",
    );
    for (t, s) in rows {
        body.push_str(&format!("{}\t{}\t{}\t{}", t.display(), s.boot, s.misses, s.counted));
        if let Some(d) = &s.deny {
            let list = d.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
            body.push_str(&format!("\t{}", if d.is_empty() { "-" } else { &list }));
        }
        body.push('\n');
    }
    body
}

fn read_seen() -> std::io::Result<HashMap<PathBuf, Seen>> {
    match fs::read_to_string(ABSORBED_SEEN_LIST) {
        Ok(s) => Ok(parse_seen(&s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
        Err(e) => Err(e),
    }
}

fn write_seen(seen: &HashMap<PathBuf, Seen>) {
    if let Err(e) = crate::statefile::write_atomic(ABSORBED_SEEN_LIST, seen_body(seen)) {
        eprintln!("nomount: could not record which absorbed binds were seen: {e:#}");
    }
}

/// target -> source of each recorded bind seen since the boot.
pub(crate) fn taken_this_boot() -> HashMap<PathBuf, PathBuf> {
    let (Some(boot), Ok(seen), Ok(pairs)) = (boot_id(), read_seen(), read_absorbed_pairs()) else {
        return HashMap::new();
    };
    pairs
        .into_iter()
        .filter(|(t, s)| seen.get(t).is_some_and(|row| row.boot == boot) && s.exists())
        .collect()
}

/// The module still makes these binds: stamp them with this boot.
fn note_seen(targets: &[PathBuf]) {
    if targets.is_empty() {
        return;
    }
    let (Some(boot), Ok(mut seen)) = (boot_id(), read_seen()) else { return };
    for t in targets {
        let deny = seen.remove(t).and_then(|s| s.deny);
        seen.insert(t.clone(), Seen { boot: boot.clone(), deny, ..Seen::default() });
    }
    write_seen(&seen);
}

/// Remember the exclusion set absorb served `t` with, so a rule another writer put on the
/// same path can be told from absorb's own.
fn note_scope(t: &Path, deny: &[u32]) {
    let Ok(mut seen) = read_seen() else { return };
    let s = seen.entry(t.to_path_buf()).or_default();
    if s.deny.as_deref() != Some(deny) {
        s.deny = Some(deny.to_vec());
        write_seen(&seen);
    }
}

/// Did absorb write the live rule with this exclusion set? Morphe serves the same APK from
/// the same source with a scope of its own. `wrote` is what absorb recorded, `want` the
/// current apkscope, None when it cannot be read.
fn scope_is_ours(live_deny: &[u32], wrote: Option<&[u32]>, want: Option<&[u32]>) -> bool {
    match (wrote, want) {
        (_, Some(w)) if w == live_deny => true,
        (Some(w), _) => w == live_deny,
        (None, None) => true,
        (None, Some(_)) => live_deny.is_empty(),
    }
}

fn scope_ours_at(t: &Path, seen: &HashMap<PathBuf, Seen>, live_deny: &[u32]) -> bool {
    !is_app_apk(t)
        || scope_is_ours(
            live_deny,
            seen.get(t).and_then(|s| s.deny.as_deref()),
            apk_scope_cached().as_deref().ok(),
        )
}

/// Count this boot against every recorded bind it did not see, and return the targets
/// that have gone unseen for SEEN_MISSES_MAX late passes. A row with no stamp yet starts
/// its count now rather than expiring on its first judgement.
fn judge_seen(
    record: &[(PathBuf, PathBuf)],
    seen: &mut HashMap<PathBuf, Seen>,
    boot: &str,
) -> Vec<PathBuf> {
    seen.retain(|t, _| record.iter().any(|(r, _)| r == t));
    let mut expired = Vec::new();
    for (t, _) in record {
        let s = seen.entry(t.clone()).or_default();
        if s.boot.is_empty() {
            *s = Seen { boot: boot.to_string(), deny: s.deny.take(), ..Seen::default() };
        }
        if s.boot == boot {
            s.misses = 0;
            continue;
        }
        if s.counted != boot {
            s.misses += 1;
            s.counted = boot.to_string();
        }
        if s.misses >= SEEN_MISSES_MAX {
            expired.push(t.clone());
        }
    }
    expired
}

/// The last absorb pass of a boot: a recorded bind its module no longer makes stops being
/// served. Without this a row lived as long as its source file did, so a module that
/// stopped binding (a toggle turned off, a version check that now fails) or one outside
/// /data/adb/modules that was disabled kept being served on every boot.
fn expire_unseen(nm: &Nm) {
    let Some(boot) = boot_id() else { return };
    let (Ok(mut record), Ok(mut seen)) = (read_absorbed_pairs(), read_seen()) else { return };
    if record.is_empty() && seen.is_empty() {
        return;
    }
    let expired = judge_seen(&record, &mut seen, &boot);
    let live = match expired.is_empty() {
        true => Vec::new(),
        false => match nm.list() {
            Ok(l) => crate::nm::parse_list(&l),
            Err(_) => {
                eprintln!(
                    "nomount: cannot list live rules - {} expired absorbed row(s) wait for the \
                     next pass",
                    expired.len()
                );
                write_seen(&seen);
                return;
            }
        },
    };
    let planned = crate::rulestate::read();
    let (mut released, mut foreign, mut held) = (Vec::new(), Vec::new(), Vec::new());
    for t in &expired {
        if !runtime_droppable(t, &[]) {
            held.push(t.display().to_string());
            continue;
        }
        let Some(src) = record.iter().find(|(r, _)| r == t).map(|(_, s)| s.clone()) else {
            continue;
        };
        // The module ships the file itself now, so the mount pass owns this rule.
        let plan = match planned.contains_key(t) {
            true => Release::Foreign,
            false => release_plan(&live, t, &src, |d| scope_ours_at(t, &seen, d)),
        };
        match plan {
            Release::Foreign => foreign.push(t.display().to_string()),
            Release::Nothing => released.push(t.display().to_string()),
            Release::Ours(rules) => {
                if rules.iter().any(|r| nm.del_rule(r).is_err()) {
                    eprintln!(
                        "nomount: could not release {} - it stays live and recorded",
                        t.display()
                    );
                    continue;
                }
                released.push(t.display().to_string());
            }
        }
        record.retain(|(r, _)| r != t);
        seen.remove(t);
    }
    if !released.is_empty() {
        println!(
            "released {} absorbed rule(s) whose module has not bound them for {SEEN_MISSES_MAX} \
             boots: {}",
            released.len(),
            released.join(", ")
        );
    }
    if !foreign.is_empty() {
        println!(
            "dropped {} absorbed row(s) whose module has not bound them for {SEEN_MISSES_MAX} \
             boots; another writer serves the path now and its rule is left alone: {}",
            foreign.len(),
            foreign.join(", ")
        );
    }
    if !held.is_empty() {
        println!(
            "held {} absorbed rule(s) on a my_* partition that have not been bound for \
             {SEEN_MISSES_MAX} boots: the next boot drops them before zygote starts, because \
             changing one on a live system has rebooted a device: {}",
            held.len(),
            held.join(", ")
        );
    }
    if !released.is_empty() || !foreign.is_empty() {
        set_absorbed_pairs(&record);
    }
    write_seen(&seen);
}

/// What releasing an expired row may delete: only the rule absorb put there, matched by its
/// recorded source, never another writer's rule on the same path.
enum Release<'a> {
    Nothing,
    Ours(Vec<&'a crate::nm::LiveRule>),
    Foreign,
}

fn release_plan<'a>(
    live: &'a [crate::nm::LiveRule],
    t: &Path,
    src: &Path,
    ours_scope: impl Fn(&[u32]) -> bool,
) -> Release<'a> {
    let here: Vec<&crate::nm::LiveRule> = live.iter().filter(|r| r.target == t).collect();
    let ours: Vec<&crate::nm::LiveRule> = here
        .iter()
        .copied()
        .filter(|r| {
            r.kind == crate::nm::LiveKind::Inject
                && r.source.as_deref() == Some(src)
                && ours_scope(&r.deny)
        })
        .collect();
    match (ours.is_empty(), here.is_empty()) {
        (false, _) => Release::Ours(ours),
        (true, true) => Release::Nothing,
        (true, false) => Release::Foreign,
    }
}

/// The boot pass, after `nm.clear`: a my_* row the late pass held is dropped by not
/// re-serving it, unless its module bound it again this boot.
pub(crate) fn drop_held_expired(pairs: Vec<(PathBuf, PathBuf)>) -> Vec<(PathBuf, PathBuf)> {
    let Ok(mut seen) = read_seen() else { return pairs };
    let (gone, kept): (Vec<_>, Vec<_>) = pairs
        .into_iter()
        .partition(|(t, _)| held_expired(t, &seen) && !still_mounted(t));
    if gone.is_empty() {
        return kept;
    }
    for (t, _) in &gone {
        seen.remove(t);
    }
    set_absorbed_pairs(&kept);
    write_seen(&seen);
    println!(
        "released {} absorbed rule(s) on a my_* partition whose module has not bound them \
         for {SEEN_MISSES_MAX} boots: {}",
        gone.len(),
        gone.iter().map(|(t, _)| t.display().to_string()).collect::<Vec<_>>().join(", ")
    );
    kept
}

fn held_expired(t: &Path, seen: &HashMap<PathBuf, Seen>) -> bool {
    !runtime_droppable(t, &[]) && seen.get(t).is_some_and(|s| s.misses >= SEEN_MISSES_MAX)
}

/// Why absorbing this bind would serve nothing, asked before it is unmounted: `inject` runs
/// the same refusals per file, but only after the pop, so a bind it refused outright was
/// gone with nothing in its place. None when at least one file would be served.
fn serves_nothing(source: &Path, target: &Path) -> Option<String> {
    fn walk(src: &Path, tgt: &Path, depth: u32, files: &mut u32, refused: &mut u32) -> bool {
        let Ok(entries) = fs::read_dir(src) else { return false };
        for e in entries.flatten() {
            let (s, t) = (e.path(), tgt.join(e.file_name()));
            if e.file_type().is_ok_and(|ft| ft.is_dir()) {
                if depth == 0 || !walk(&s, &t, depth - 1, files, refused) {
                    return false;
                }
                continue;
            }
            *files += 1;
            if file_refusal(&s, &t).is_some() {
                *refused += 1;
            }
        }
        true
    }
    if !source.is_dir() {
        return file_refusal(source, target).map(str::to_string);
    }
    let (mut files, mut refused) = (0u32, 0u32);
    if !walk(source, target, TREE_SCAN_DEPTH, &mut files, &mut refused) {
        return Some("its source directory could not be read through".into());
    }
    (files > 0 && refused == files).then(|| format!("all {files} file(s) in it are refused"))
}

fn file_refusal(source: &Path, target: &Path) -> Option<&'static str> {
    crate::mount::path_is_representable(target)
        .and(crate::mount::path_is_representable(source))
        .err()
        .or_else(|| crate::mount::absorb_refusal(source))
}

/// Recorded rows whose bind is mounted right now, as recorded: a file bind, or a leaf of a
/// directory bind absorb split into per-file rules.
fn sighted(record: &[(PathBuf, PathBuf)], surveyed: &[Surveyed]) -> Vec<PathBuf> {
    record
        .iter()
        .filter(|(t, s)| {
            surveyed.iter().any(|b| {
                t.strip_prefix(&b.target).is_ok_and(|rel| {
                    if rel.as_os_str().is_empty() { b.source == *s } else { b.source.join(rel) == *s }
                })
            })
        })
        .map(|(t, _)| t.clone())
        .collect()
}

fn module_on_disk(id: &str) -> bool {
    Path::new("/data/adb/modules").join(id).is_dir()
        || Path::new("/data/adb/modules_update").join(id).is_dir()
}

fn label_apk_readable(p: &Path) -> bool {
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) else { return false };
    let ctx = c"u:object_r:apk_data_file:s0";
    let rc = unsafe {
        libc::lsetxattr(
            c.as_ptr(),
            c"security.selinux".as_ptr(),
            ctx.as_ptr().cast(),
            ctx.to_bytes_with_nul().len(),
            0,
        )
    };
    if rc != 0 {
        eprintln!(
            "nomount: could not label {} apk_data_file ({}) - not serving it: an app cannot read adb_data_file, and serving it anyway gives a null Resources and a crash in handleBindApplication",
            p.display(),
            std::io::Error::last_os_error()
        );
        return false;
    }
    true
}

pub fn reapply_absorbed(nm: &Nm, early: bool) -> u32 {
    match read_absorbed_pairs() {
        Ok(p) => {
            let (n, failed) = reapply_pairs(nm, &p, early);
            if failed > 0 {
                eprintln!("nomount: {failed} recorded APK rule(s) could not be re-served");
            }
            n
        }
        Err(e) => {
            eprintln!(
                "nomount: could not read {ABSORBED_LIST} ({e}) -- no recorded APK rule was \
                 re-served this pass"
            );
            0
        }
    }
}

pub fn reapply_absorbed_pairs(nm: &Nm, pairs: &[(PathBuf, PathBuf)]) -> (u32, u32) {
    reapply_pairs(nm, pairs, true)
}

fn reassertable_now(target: &Path, early: bool) -> bool {
    early || runtime_droppable(target, &[])
}

/// Does the live rule's exclusion set still match what apkscope asks for?
///
/// `add_rule` decides scope by `is_app_apk(target)`, so the question only applies there:
/// a non-APK absorbed rule carries no deny set and must not read as permanently stale.
///
/// Comparing the slices directly is sound because both ends are canonical --
/// `resolve_appid_list` sorts and dedups, and the engine refuses a scope that is not
/// sorted and strictly increasing (`nm_scope_invalid`).
///
/// An UNREADABLE apkscope answers true, i.e. leave the rule alone. Every caller reacts to
/// a mismatch by deleting and re-adding, and `add_rule` refuses an unresolvable list by
/// design rather than serve unscoped -- so answering false here would delete a working
/// rule and then fail to put it back. Today an unreadable list leaves the live rule
/// serving, and that is the direction that cannot be wrong in a way nobody can undo.
fn apk_scope_current(target: &Path, live_deny: &[u32]) -> bool {
    scope_decision(is_app_apk(target), apk_scope_cached().as_deref().ok(), live_deny)
}

/// The decision alone, so it can be tested: apk_scope_cached() is a OnceLock over a path
/// on the device, and the Err arm -- the one that must answer "leave it alone" -- is
/// otherwise unreachable from a host test.
///
/// `want: None` is an unreadable apkscope.
fn scope_decision(is_apk: bool, want: Option<&[u32]>, live_deny: &[u32]) -> bool {
    if !is_apk {
        return true;
    }
    match want {
        Some(w) => w == live_deny,
        None => true,
    }
}

/// (re-served, failed). A failure here was silent: the boot summary said "0 failed".
fn reapply_pairs(nm: &Nm, pairs: &[(PathBuf, PathBuf)], early: bool) -> (u32, u32) {
    let Ok(live) = nm.list() else {
        eprintln!(
            "nomount: cannot enumerate live rules - skipping the absorbed-rule re-serve this \
             pass (re-adding blind would d_drop rules that are already live)"
        );
        return (0, pairs.len() as u32);
    };
    // target -> its live exclusion set, not just a set of targets. Dropping `deny` here
    // is what made editing apkscope inert: the skip below saw the target was live and
    // moved on, so an absorbed APK kept serving to the very app the operator had just
    // excluded, until the next reboot did a full clear-and-rebuild.
    let live_scoped: std::collections::HashMap<PathBuf, (Option<PathBuf>, Vec<u32>)> =
        crate::nm::parse_list(&live)
            .into_iter()
            .filter(|r| r.kind == crate::nm::LiveKind::Inject)
            .map(|r| (r.target, (r.source, r.deny)))
            .collect();
    let (skips, _, skips_unreadable) = skip_list();
    if skips_unreadable {
        return (0, pairs.len() as u32);
    }
    let (mut n, mut failed) = (0u32, 0u32);
    let mut seen: Vec<PathBuf> = Vec::new();
    // Rows to forget: another writer's rule serves the target, or the mount stays.
    let mut foreign: Vec<&Path> = Vec::new();
    let leave_apps = pairs.iter().any(|(t, _)| is_app_apk(t)) && app_rules_unsafe();
    let scopes = read_seen().unwrap_or_default();
    for (target, source) in pairs {
        if !source.exists() || !target.exists() {
            continue;
        }
        if let Err(why) = crate::mount::path_is_representable(target)
            .and(crate::mount::path_is_representable(source))
        {
            eprintln!(
                "nomount: not re-serving the recorded rule {} <- {}: {why}",
                target.display(),
                source.display()
            );
            continue;
        }
        if let Some(id) = serving_module(source, module_on_disk) {
            if !crate::mount::module_enabled(&Path::new("/data/adb/modules").join(&id)) {
                continue;
            }
        }
        // Opted out since it was recorded: left to the module, and absorb drops the row.
        if is_skipped(source, target, &skips) {
            continue;
        }
        // Recorded during a my_hookless trial that is now off: the module's own bind serves it.
        if reserve_mode(target) != crate::mount::Serve::Inject {
            continue;
        }
        let live = live_scoped.get(target);
        if let Some((live_src, live_deny)) = live {
            if live_src.as_deref() != Some(source.as_path()) {
                eprintln!(
                    "nomount: not re-serving {} - a live rule from another source owns it; \
                     leaving that writer's rule alone",
                    target.display()
                );
                continue;
            }
            if !scope_ours_at(target, &scopes, live_deny) {
                eprintln!(
                    "nomount: {} is served by another writer's rule with its own exclusions - \
                     leaving it and dropping the absorbed row",
                    target.display()
                );
                foreign.push(target);
                continue;
            }
            // A live one stays until the reboot: without it the app falls back to stock.
            if (leave_apps && is_app_apk(target)) || apk_scope_current(target, live_deny) {
                continue;
            }
        } else if leave_apps && is_app_apk(target) {
            println!("not serving {} again ({APP_MOUNT_LEFT})", target.display());
            foreign.push(target);
            continue;
        }
        if !reassertable_now(target, early) {
            eprintln!(
                "nomount: not re-serving {} at runtime - it is on a my_* partition, and \
                 re-asserting one of those on a live system has rebooted a device; the next \
                 boot re-serves it before zygote starts",
                target.display()
            );
            continue;
        }
        // The owning module re-made its bind before this pass. Before zygote, take it over
        // here when it is exactly the recorded bind, or it sits in mountinfo until absorb
        // runs at +10 s. Anything else on the path is left alone, as before.
        let pops = if !still_mounted(target) {
            0
        } else {
            match boot_takeover_pops(target, source, early) {
                Ok(n) => n,
                Err(why) => {
                    eprintln!("nomount: not re-serving {} - {why}", target.display());
                    continue;
                }
            }
        };
        if is_app_apk(target) && !label_apk_readable(source) {
            continue;
        }
        // A recorded pair is re-served without walking leaves, so the refusals `inject`
        // applies per leaf never ran for it: a source that has since become a symlink, a
        // .replace marker or anything else the planner refuses was re-served from the
        // record as though it had been vetted.
        if let Some(why) = crate::mount::absorb_refusal(source) {
            eprintln!(
                "nomount: not re-serving {} from {} - {why}",
                target.display(),
                source.display()
            );
            continue;
        }
        if pops > 0 {
            if let Some(why) = apk_scope_blocks(target, nm.version().unwrap_or(0)) {
                eprintln!(
                    "nomount: not taking over the bind on {} at boot: {why}",
                    target.display()
                );
                continue;
            }
            pop_owned(target, pops);
            if still_mounted(target) {
                eprintln!(
                    "nomount: {} still has a mount on it after the unmount - leaving it for \
                     absorb (injecting anyway would strand it in mountinfo)",
                    target.display()
                );
                failed += 1;
                continue;
            }
            seen.push(target.clone());
        }
        if let Some((_, live_deny)) = live {
            // Live, but with the wrong audience, and every skip check above has passed:
            // only now drop it. del first: add_rule would otherwise be a second rule on a
            // vpath the engine already has, and the delete key is the whole scope.
            eprintln!(
                "nomount: {} is live with a stale exclusion set - re-serving it with the \
                 current apkscope",
                target.display()
            );
            if nm.del_any(target).is_err() {
                eprintln!(
                    "nomount: could not drop the stale rule for {} - it keeps the old \
                     exclusion set until the next boot",
                    target.display()
                );
                continue;
            }
            if add_rule(nm, target, source) {
                n += 1;
            } else if restore_rule(nm, target, source, live_deny).is_err() {
                failed += 1;
                eprintln!(
                    "nomount: {} could not be re-served and its previous rule could not be \
                     restored - it is unserved until the next boot",
                    target.display()
                );
            }
            continue;
        }
        if add_rule(nm, target, source) {
            n += 1;
        } else {
            failed += 1;
            if pops > 0 && !rebind(source, target) {
                eprintln!(
                    "nomount: {} could not be served after its bind was taken down, and the \
                     bind could not be put back - the stock file shows until the next boot",
                    target.display()
                );
            }
        }
    }
    note_seen(&seen);
    if !foreign.is_empty() {
        if let Ok(mut record) = read_absorbed_pairs() {
            record.retain(|(t, _)| !foreign.contains(&t.as_path()));
            set_absorbed_pairs(&record);
        }
    }
    (n, failed)
}

/// The recorded pairs whose rule is live, or all of them when the rules cannot be listed.
pub(crate) fn live_pairs(nm: &Nm, pairs: &[(PathBuf, PathBuf)]) -> Vec<(PathBuf, PathBuf)> {
    let Ok(l) = nm.list() else { return pairs.to_vec() };
    let live = crate::nm::parse_list(&l);
    pairs
        .iter()
        .filter(|(t, s)| live.iter().any(|r| r.target == *t && r.source.as_deref() == Some(s)))
        .cloned()
        .collect()
}

/// How many mounts to pop at `target` to serve `source` there instead, or why not.
fn boot_takeover_pops(target: &Path, source: &Path, early: bool) -> Result<usize, String> {
    if !early {
        return Err("something is mounted on it; injecting over a live mount strands it in \
                    mountinfo until reboot"
            .into());
    }
    let rows = read_mountinfo(MOUNTINFO).map_err(|_| Hold::Unread.why())?;
    recorded_bind_pops(&rows, target, source).map_err(|h| h.why())
}

fn recorded_bind_pops(rows: &[MountRow], target: &Path, source: &Path) -> Result<usize, Hold> {
    let only = HashSet::from([(target.to_path_buf(), source.to_path_buf())]);
    unmounts_needed(rows, target, source, target, &only)
}

/// Put a module's bind back after the rule meant to replace it could not be added.
fn rebind(source: &Path, target: &Path) -> bool {
    let (Ok(s), Ok(t)) = (
        std::ffi::CString::new(source.as_os_str().as_encoded_bytes()),
        std::ffi::CString::new(target.as_os_str().as_encoded_bytes()),
    ) else {
        return false;
    };
    unsafe {
        libc::mount(s.as_ptr(), t.as_ptr(), std::ptr::null(), libc::MS_BIND, std::ptr::null()) == 0
    }
}

fn restore_rule(nm: &Nm, target: &Path, source: &Path, deny: &[u32]) -> anyhow::Result<()> {
    if deny.is_empty() {
        nm.add(target, source)
    } else {
        nm.add_scoped(target, source, deny)
    }
}

pub fn read_absorbed_targets() -> std::io::Result<HashSet<PathBuf>> {
    Ok(read_absorbed_pairs()?.into_iter().map(|(t, _)| t).collect())
}

fn absorbed_pairs_body(pairs: &[(PathBuf, PathBuf)]) -> String {
    let mut body = String::from(
        "# Targets absorb re-serves as injections; reload keeps these.\n\
         # <target>\\t<source> -- the source lets the boot pass re-serve it without\n\
         # waiting for the owning module to mount again.\n",
    );
    for (t, src) in pairs {
        if let Err(why) = crate::mount::path_is_representable(t)
            .and(crate::mount::path_is_representable(src))
        {
            eprintln!(
                "nomount: not recording {} <- {}: {why}",
                t.display(),
                src.display()
            );
            continue;
        }
        body.push_str(&t.to_string_lossy());
        body.push('\t');
        body.push_str(&src.to_string_lossy());
        body.push('\n');
    }
    body
}

pub fn set_absorbed_pairs(pairs: &[(PathBuf, PathBuf)]) {
    if let Some(d) = Path::new(ABSORBED_LIST).parent() {
        let _ = fs::create_dir_all(d);
    }
    let body = absorbed_pairs_body(pairs);
    if let Err(e) = crate::statefile::write_atomic(ABSORBED_LIST, &body) {
        eprintln!("nomount: could not record absorbed targets: {e:#}");
    }
}

pub(crate) fn still_mounted(p: &Path) -> bool {
    read_mountinfo(MOUNTINFO)
        .map(|rows| rows.iter().any(|r| r.target == p))
        .unwrap_or(true)
}

pub(crate) fn servable(target: &Path, aliases: &[(PathBuf, PathBuf)]) -> PathBuf {
    if matches!(crate::mount::serve_mode(target), crate::mount::Serve::Inject) {
        return target.to_path_buf();
    }
    for (a, b) in aliases {
        if let Ok(tail) = target.strip_prefix(a) {
            let alt = b.join(tail);
            if matches!(crate::mount::serve_mode(&alt), crate::mount::Serve::Inject) {
                return alt;
            }
        }
    }
    target.to_path_buf()
}

/// On a my_* partition: /my_* or its /mnt/vendor/my_* mount, not any name starting `my_`.
pub(crate) fn on_my_partition(p: &Path) -> bool {
    let mut c = p.components().skip(1).map(|c| c.as_os_str().to_str().unwrap_or(""));
    match c.next() {
        Some(s) if s.starts_with("my_") => true,
        Some("mnt") => c.next() == Some("vendor") && c.next().is_some_and(|s| s.starts_with("my_")),
        _ => false,
    }
}

pub(crate) fn runtime_droppable(target: &Path, aliases: &[(PathBuf, PathBuf)]) -> bool {
    !on_my_partition(target) && !on_my_partition(&servable(target, aliases))
}

pub(crate) fn umount_detach(p: &Path) -> bool {
    let Ok(c) = CString::new(p.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) == 0 }
}

/// Unmount a path inside another process's mount namespace.
///
/// Zygote's namespace is the one every app inherits, so a bind made there is visible in every
/// app's own mount table however clean ours is. setns(CLONE_NEWNS) refuses a multi-threaded
/// caller and there is no way back to our own namespace afterwards, so the move happens in a
/// forked child that exists only to leave the namespace it entered.
fn umount_detach_in(pid: &str, p: &Path) -> bool {
    let (Ok(target), Ok(ns)) = (
        CString::new(p.as_os_str().as_encoded_bytes()),
        CString::new(format!("/proc/{pid}/ns/mnt")),
    ) else {
        return false;
    };
    unsafe {
        let child = libc::fork();
        if child < 0 {
            return false;
        }
        if child == 0 {
            let fd = libc::open(ns.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            if fd < 0 {
                libc::_exit(1);
            }
            if libc::setns(fd, libc::CLONE_NEWNS) != 0 {
                libc::_exit(2);
            }
            let rc = libc::umount2(target.as_ptr(), libc::MNT_DETACH);
            libc::_exit(if rc == 0 { 0 } else { 3 });
        }
        let mut status: libc::c_int = 0;
        if libc::waitpid(child, &mut status, 0) < 0 {
            return false;
        }
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    }
}

/// The only cross-namespace mounts absorb may unmount. A `Redundant` or `Shadowed` path is served by
/// a live injection, so removing it changes nothing an app can read; every other disposition
/// names a mount whose content the owning module is the only source of, and taking that away
/// in a namespace the owner cannot see would break it with no way to notice.
///
/// Carries the same `my_*` refusal the in-namespace pass applies: at runtime a `my_*` mount is
/// left alone because unmounting it without re-asserting the rule reverts the path to the stock
/// file, and re-asserting one at runtime has rebooted a device. Zygote's namespace is the one
/// every app inherits, so it is the last place to make that exception.
pub(crate) fn droppable_elsewhere(
    d: &Disposition,
    target: &Path,
    aliases: &[(PathBuf, PathBuf)],
    early: bool,
) -> bool {
    matches!(d, Disposition::Redundant | Disposition::Shadowed(_)) && (early || runtime_droppable(target, aliases))
}

/// How many unmounts clear `target`, or None when one of its mounts is not in `droppable`:
/// an unmount takes the top one, whichever that is. Nor when a foreign mount is above the path
/// the rule is on: what the unmount uncovers is then that mount's file, not the rule's.
fn elsewhere_pops(
    rows: &[MountRow],
    target: &Path,
    droppable: &HashSet<(PathBuf, PathBuf)>,
) -> Option<usize> {
    // `rows` is that namespace's table, whose aliases need not be ours.
    if foreign_ancestor(rows, &servable(target, &mount_aliases(rows))).is_some() {
        return None;
    }
    let roots = fs_roots(rows);
    let here: Vec<&MountRow> = rows.iter().filter(|r| r.target == target).collect();
    let ours = |r: &&MountRow| {
        source_of(r, &roots).is_some_and(|s| droppable.contains(&(target.to_path_buf(), s)))
    };
    (here.iter().all(ours) && mounted_inside(rows, target).is_none()).then_some(here.len())
}

/// Fails closed: an unreadable mount table counts as "still mounted". Re-read before each
/// unmount, since a mount can land on top in between.
fn drop_elsewhere(
    pid: &str,
    target: &Path,
    droppable: &HashSet<(PathBuf, PathBuf)>,
) -> bool {
    let left = || {
        let rows = read_mountinfo(&format!("/proc/{pid}/mountinfo")).ok()?;
        elsewhere_pops(&rows, target, droppable)
    };
    let Some(n) = left() else { return false };
    for _ in 0..n {
        match left() {
            Some(0) => return true,
            Some(_) if umount_detach_in(pid, target) => {}
            _ => return false,
        }
    }
    left() == Some(0)
}

fn already_serving(target: &Path, source: &Path) -> bool {
    let (Ok(t), Ok(s)) = (fs::metadata(target), fs::metadata(source)) else { return false };
    t.len() == s.len()
}

/// Delete a live rule and add it again as it is.
fn refresh_rule(nm: &Nm, target: &Path, source: &Path) -> bool {
    let Ok(list) = nm.list_retry() else { return false };
    let live = crate::nm::parse_list(&list)
        .into_iter()
        .find(|r| r.uid == 0 && r.target == target && r.source.as_deref() == Some(source));
    let Some(live) = live else {
        eprintln!(
            "nomount: {} is unmounted, but its rule is gone, so nothing was put back",
            target.display()
        );
        return false;
    };
    // A uid range the Suite never sets.
    if !matches!(live.uid_end, 0 | u32::MAX) {
        eprintln!(
            "nomount: {} is unmounted, but its rule covers only some uids, so it was not \
             refreshed",
            target.display()
        );
        return false;
    }
    let gone = (0..2).any(|_| {
        nm.del_rule(&live)
            .map_err(|e| eprintln!("nomount: absorb: could not refresh {}: {e:#}", target.display()))
            .is_ok()
    });
    if !gone {
        return false;
    }
    let back = (0..2).any(|_| {
        nm.add_again(&live)
            .map_err(|e| eprintln!("nomount: absorb: could not serve {}: {e:#}", target.display()))
            .is_ok()
    });
    if !back {
        eprintln!(
            "nomount: {} is unmounted, but its rule could not be put back, so it may show the \
             stock file",
            target.display()
        );
    }
    back
}

fn same_bytes(a: &Path, b: &Path) -> bool {
    use std::io::Read;
    // Opening a FIFO would wait for a writer.
    if ![a, b].iter().all(|p| p.is_file()) {
        return false;
    }
    let (Ok(mut a), Ok(mut b)) = (fs::File::open(a), fs::File::open(b)) else { return false };
    let (mut x, mut y) = (Vec::new(), Vec::new());
    loop {
        x.clear();
        y.clear();
        let part = 1 << 20;
        if a.by_ref().take(part).read_to_end(&mut x).is_err()
            || b.by_ref().take(part).read_to_end(&mut y).is_err()
            || x != y
        {
            return false;
        }
        if x.is_empty() {
            return true;
        }
    }
}

/// What became of one rule: Kept was live already and was left as it is.
enum Put {
    Added,
    Kept,
    Failed,
}

fn add_repointing(nm: &Nm, target: &Path, source: &Path, live: &LiveMap,
                  scopes: &ScopeMap) -> Put {
    if let Err(why) = crate::mount::path_is_representable(target)
        .and(crate::mount::path_is_representable(source))
    {
        eprintln!(
            "nomount: absorb: refusing {} <- {} - {why}",
            target.display(),
            source.display()
        );
        return Put::Failed;
    }
    // The same refusals `inject` makes per leaf. This is the other door into add_rule --
    // reached from reapply_pairs and refresh_app_apks, neither of which walks leaves -- so
    // a source the planner exists to refuse could be served through here, a symlink into a
    // world-writable place being the one that matters.
    if let Some(why) = crate::mount::absorb_refusal(source) {
        eprintln!(
            "nomount: absorb: refusing {} <- {} - {why}",
            target.display(),
            source.display()
        );
        return Put::Failed;
    }
    match live.get(target) {
        // `scopes` as well as the source: a rule can be serving the right bytes to the
        // wrong audience. Without this the arm below short-circuited to "nothing to do"
        // whenever source and size matched, so an apkscope edit never reached a rule that
        // was already live -- see apk_scope_current().
        Some(cur)
            if cur.as_path() == source
                && already_serving(target, source)
                && apk_scope_current(target, scopes.get(target).map_or(&[][..], |d| d)) =>
        {
            Put::Kept
        }
        Some(cur)
            if cur.as_path() == source
                && !scope_ours_at(
                    target,
                    &read_seen().unwrap_or_default(),
                    scopes.get(target).map_or(&[][..], |d| d),
                ) =>
        {
            Put::Kept
        }
        Some(prev) => {
            let prev = prev.clone();
            let _ = nm.del_any(target);
            if add_rule(nm, target, source) {
                return Put::Added;
            }
            #[allow(clippy::needless_return)]
            if add_rule(nm, target, &prev) {
                eprintln!(
                    "nomount: absorb: could not re-point {} at {} -- restored the previous rule",
                    target.display(),
                    source.display()
                );
            } else {
                eprintln!(
                    "nomount: absorb: {} now has NO rule - re-point and restore both failed",
                    target.display()
                );
            }
            Put::Failed
        }
        None => {
            if add_rule(nm, target, source) {
                return Put::Added;
            }
            eprintln!(
                "nomount: absorb: could not install a rule for {} <- {} - that path is not \
                 served",
                target.display(),
                source.display()
            );
            Put::Failed
        }
    }
}

type LiveMap = std::collections::HashMap<PathBuf, PathBuf>;
/// target -> its live exclusion set. Separate from LiveMap so every existing use of
/// the source map is untouched; only the places that decide "already correct" need it.
type ScopeMap = std::collections::HashMap<PathBuf, Vec<u32>>;

fn live_injects(nm: &Nm) -> Result<(LiveMap, ScopeMap)> {
    let l = nm.list_retry()?;
    let rules = crate::nm::parse_list(&l);
    let scopes = rules
        .iter()
        .filter(|r| r.uid == 0)
        .map(|r| (r.target.clone(), r.deny.clone()))
        .collect();
    let live = rules
        .into_iter()
        .filter(|r| r.uid == 0)
        .filter_map(|r| r.source.map(|src| (r.target, src)))
        .collect();
    Ok((live, scopes))
}

/// What a pass serves now.
#[derive(Default)]
struct Served {
    pairs: Vec<(PathBuf, PathBuf)>,
    /// Each rule this pass put on, with the identity of the file it holds.
    held: Vec<(PathBuf, String)>,
}

fn serve_file(nm: &Nm, source: &Path, target: &Path, out: &mut Served, live: &LiveMap,
              scopes: &ScopeMap) -> bool {
    // Read first: a file swapped in after the add would pass for the one the engine holds.
    let id = crate::rulestate::identity(source);
    match (add_repointing(nm, target, source, live, scopes), id) {
        (Put::Failed, _) => return false,
        (Put::Added, Some(id)) => out.held.push((target.to_path_buf(), id)),
        _ => {}
    }
    out.pairs.push((target.to_path_buf(), source.to_path_buf()));
    true
}

fn inject(nm: &Nm, source: &Path, target: &Path, out: &mut Served, live: &LiveMap,
          scopes: &ScopeMap, refused: &mut u32) -> u32 {
    let mut failed = 0u32;
    if source.is_dir() {
        let entries = match std::fs::read_dir(source) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("nomount: cannot read {} to absorb it: {e}", source.display());
                return 1;
            }
        };
        for e in entries.flatten() {
            let Ok(ft) = e.file_type() else {
                failed += 1;
                continue;
            };
            let child_src = e.path();
            let child_tgt = target.join(e.file_name());
            if ft.is_dir() {
                failed += inject(nm, &child_src, &child_tgt, out, live, scopes, refused);
            } else if let Some(why) = crate::mount::absorb_refusal(&child_src) {
                // A refusal, not a failure: the planner declines the same entry, so absorb
                // says why and leaves it rather than counting it against the module. It is
                // still counted, because a bind whose entries are ALL refused served nothing
                // and must not be mistaken for an empty one and whiteouted.
                *refused += 1;
                println!(
                    "nomount: not absorbing {} -> {} - {why}",
                    child_tgt.display(),
                    child_src.display()
                );
            } else if !serve_file(nm, &child_src, &child_tgt, out, live, scopes) {
                failed += 1;
            }
        }
    } else if let Some(why) = crate::mount::absorb_refusal(source) {
        *refused += 1;
        println!(
            "nomount: not absorbing {} -> {} - {why}",
            target.display(),
            source.display()
        );
    } else if !serve_file(nm, source, target, out, live, scopes) {
        failed += 1;
    }
    failed
}

pub(crate) fn pkg_of_apk_target(target: &Path) -> Option<String> {
    if !is_app_apk(target) {
        return None;
    }
    let dir = target.parent()?.file_name()?.to_str()?;
    let (pkg, _gen) = dir.split_once('-')?;
    (!pkg.is_empty() && pkg.contains('.')).then(|| pkg.to_string())
}

fn current_apk_of(pkg: &str) -> Result<Option<PathBuf>> {
    let out = std::process::Command::new("/system/bin/pm")
        .args(["path", pkg])
        .output()
        .context("exec /system/bin/pm path")?;
    if !out.status.success() {
        anyhow::bail!("pm path {pkg} exited {:?}", out.status.code());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("package:"))
        .map(|p| PathBuf::from(p.trim())))
}

/// (updated, uninstalled): absorbed APK rules dropped because their app moved.
///
/// An updated app is dropped, not re-pointed. The patched APK was built for the version the
/// module bound it over, and serving it at the new path put an old base next to the new
/// version's splits, native libraries and dex, which the module's own version check refuses
/// to do. The module binds again once that check passes, and absorb takes it over.
pub fn refresh_app_apks(nm: &Nm) -> (u32, u32) {
    let (mut updated, mut stale) = (0u32, 0u32);
    let Ok(list) = nm.list() else { return (0, 0) };
    // Only the rules absorb recorded. Another writer's rule on an APK (Morphe's scoped
    // one, a `vfs add --uid-excluded`) is that writer's to handle.
    let recorded: std::collections::HashMap<PathBuf, PathBuf> = match read_absorbed_pairs() {
        Ok(v) => v.into_iter().collect(),
        Err(e) => {
            eprintln!(
                "nomount: could not read {ABSORBED_LIST} ({e}) - not re-pointing any APK rule \
                 this pass, since which ones are ours is unknown"
            );
            return (0, 0);
        }
    };
    let mut pm_failed = false;
    let mut dropped: Vec<PathBuf> = Vec::new();
    for r in crate::nm::parse_list(&list) {
        let Some(source) = r.source else { continue };
        let target = r.target.as_path();
        if !is_app_apk(target) || target.exists() {
            continue;
        }
        if recorded.get(target) != Some(&source) {
            continue;
        }
        let Some(pkg) = pkg_of_apk_target(target) else { continue };
        match current_apk_of(&pkg) {
            Err(_) => {
                if !pm_failed {
                    pm_failed = true;
                    eprintln!(
                        "nomount: pm is not answering; leaving absorbed APK rules untouched \
                         this pass rather than dropping them as uninstalled"
                    );
                }
            }
            Ok(Some(now)) if now != *target && !source.exists() => {
                eprintln!(
                    "nomount: {pkg} moved to {} but {} is not there right now -- leaving the \
                     rule and its record alone rather than dropping them as an uninstall",
                    now.display(),
                    source.display()
                );
            }
            Ok(Some(now)) if now != *target && !is_app_apk(&now) => {
                eprintln!(
                    "nomount: pm reports {pkg} at {} which is not an installed-APK path; \
                     leaving the absorbed rule alone",
                    now.display()
                );
            }
            Ok(Some(now)) if now != *target => {
                if !release_rule(nm, target) {
                    eprintln!(
                        "nomount: {pkg} was updated, but its absorbed rule on {} could not be \
                         dropped - it keeps serving the old patched APK",
                        target.display()
                    );
                    continue;
                }
                println!(
                    "nomount: {pkg} was updated (now {}): dropped its absorbed rule rather than \
                     serve an APK patched for the old version; the module serves it again once \
                     its own version check passes",
                    now.display()
                );
                dropped.push(target.to_path_buf());
                updated += 1;
            }
            Ok(_) => {
                if !release_rule(nm, target) {
                    eprintln!(
                        "nomount: the absorbed rule on {} could not be dropped - trying again on the next pass",
                        target.display()
                    );
                    continue;
                }
                dropped.push(target.to_path_buf());
                stale += 1;
            }
        }
    }
    if !dropped.is_empty() {
        rewrite_absorbed_after_refresh(&[], &dropped);
    }
    (updated, stale)
}

fn rewrite_absorbed_after_refresh(moved: &[(PathBuf, PathBuf)], dropped: &[PathBuf]) {
    let all = match read_absorbed_pairs() {
        Ok(v) => v,
        Err(e) => {
            eprintln!(
                "nomount: could not read {ABSORBED_LIST} ({e}) - not rewriting it, so the \
                 re-pointed APK rule(s) are unrecorded until the next successful absorb"
            );
            return;
        }
    };
    let (next, changed) = apply_apk_refresh(all, moved, dropped);
    if changed {
        set_absorbed_pairs(&next);
    }
}

fn apply_apk_refresh(
    mut pairs: Vec<(PathBuf, PathBuf)>,
    moved: &[(PathBuf, PathBuf)],
    dropped: &[PathBuf],
) -> (Vec<(PathBuf, PathBuf)>, bool) {
    let before = pairs.clone();
    for (t, _) in pairs.iter_mut() {
        if let Some((_, now)) = moved.iter().find(|(old, _)| old == t) {
            *t = now.clone();
        }
    }
    pairs.retain(|(t, _)| !dropped.iter().any(|d| d == t));
    let mut seen: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let mut keep: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(pairs.len());
    for p in pairs.into_iter().rev() {
        if seen.insert(p.0.clone()) {
            keep.push(p);
        }
    }
    let mut pairs = keep;
    pairs.sort();
    let changed = pairs != before;
    (pairs, changed)
}

pub(crate) fn on_rom_path(p: &str) -> bool {
    ROM_ROOTS.iter().any(|r| {
        p.starts_with(r) || (r.ends_with('/') && p == r.trim_end_matches('/'))
    })
}

/// on_rom_path over ROM_ROOTS_SEEN: for the checks that report a mount, not for absorb.
pub(crate) fn on_rom_path_seen(p: &str) -> bool {
    ROM_ROOTS_SEEN.iter().any(|r| p.starts_with(r) || p == r.trim_end_matches('/'))
}

pub(crate) const ROM_ROOTS: &[&str] =
    &["/system/", "/product/", "/vendor/", "/system_ext/", "/odm/", "/oem/", "/my_"];

/// What the foreign-mount and overlay checks look at: ROM_ROOTS plus partitions the planner
/// serves that absorb does not act on yet. The dlkm three hold kernel modules, and taking a
/// mount over there wants a device test first; reporting one does not.
const ROM_ROOTS_SEEN: &[&str] = &[
    "/system/", "/product/", "/vendor/", "/system_ext/", "/odm/", "/oem/", "/my_",
    "/vendor_dlkm/", "/system_dlkm/", "/odm_dlkm/", "/mi_ext/",
];

pub(crate) fn is_loop_dev(dev: &str) -> bool {
    dev.split(':').next() == Some("7")
}

pub(crate) fn foreign_rom_rows(rows: &[MountRow]) -> Vec<(String, bool)> {
    foreign_rom_rows_with(rows, &loop_backing_file)
}

/// What a loop device reads from, e.g. OxygenOS's /system_ext/opex/*.opex behind /mnt/opex.
fn loop_backing_file(source: &str) -> Option<String> {
    let name = Path::new(source).file_name()?.to_str()?;
    if !name.starts_with("loop") {
        return None;
    }
    let s = fs::read_to_string(format!("/sys/block/{name}/loop/backing_file")).ok()?;
    Some(s.trim_end().to_string())
}

fn foreign_rom_rows_with(rows: &[MountRow], backing: &dyn Fn(&str) -> Option<String>) -> Vec<(String, bool)> {
    let roots = ROM_ROOTS_SEEN;
    let data_dev = rows.iter().find(|r| r.target == Path::new("/data")).map(|r| r.dev.clone());
    let mut hits: Vec<(String, bool)> = Vec::new();
    for r in rows {
        let t = r.target.to_string_lossy();
        if !roots.iter().any(|root| t.starts_with(root)) {
            continue;
        }
        if r.root.starts_with("/adb/modules/") || r.root.starts_with("/data/adb/modules/") {
            continue;
        }
        if rom_over_rom(r, rows) {
            continue;
        }
        let subtree_bind = r.root != "/";
        let off_userdata = data_dev.as_deref() == Some(r.dev.as_str());
        let loop_image = is_loop_dev(&r.dev);
        if subtree_bind
            || off_userdata
            || loop_image
            || overlay_foreign_layer(r, rows, data_dev.as_deref(), backing).is_some()
        {
            hits.push((format!("{} (root={}, dev={})", t, r.root, r.dev), loop_image));
        }
    }
    hits
}

/// A ROM file or folder mounted over another one. Motorola, OnePlus and Realme do this from
/// init to pick a region's files.
pub(crate) fn rom_over_rom(r: &MountRow, rows: &[MountRow]) -> bool {
    let on_rom = |t: &Path| ROM_ROOTS_SEEN.iter().any(|root| format!("{}/", t.display()).starts_with(root));
    r.root != "/"
        && on_rom(&r.target)
        // A tmpfs or an overlay has no device of its own.
        && !r.dev.starts_with("0:")
        && !is_loop_dev(&r.dev)
        && r.superopts.split(',').next() == Some("ro")
        && rows.iter().any(|o| {
            let partition = o.target.components().count() == 2 && on_rom(&o.target);
            o.dev == r.dev && o.root == "/" && (o.target == Path::new("/") || partition)
        })
}

/// Overlays laid over a ROM path with a layer that is not ROM content, each with that layer.
/// Their root is "/", so the source-based mount counts never see them.
pub(crate) fn foreign_overlays(rows: &[MountRow]) -> Vec<(&MountRow, PathBuf)> {
    foreign_overlays_with(rows, &loop_backing_file)
}

fn foreign_overlays_with<'a>(
    rows: &'a [MountRow],
    backing: &dyn Fn(&str) -> Option<String>,
) -> Vec<(&'a MountRow, PathBuf)> {
    let data_dev = rows.iter().find(|r| r.target == Path::new("/data")).map(|r| r.dev.as_str());
    rows.iter()
        .filter(|r| ROM_ROOTS_SEEN.iter().any(|root| r.target.to_string_lossy().starts_with(root)))
        .filter_map(|r| {
            overlay_foreign_layer(r, rows, data_dev, backing).map(|l| (r, PathBuf::from(l)))
        })
        .collect()
}

/// The first layer of an overlay that is not ROM content. OxygenOS's own /product overlays
/// stack my_* and /product only; a module that stages its tree on /data, a tmpfs, a ramdisk
/// or a loop image and lays an overlay over the ROM has a layer that is neither.
fn overlay_foreign_layer(
    r: &MountRow,
    rows: &[MountRow],
    data_dev: Option<&str>,
    backing: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    if r.fstype != "overlay" {
        return None;
    }
    let layers = |keys: &[&str]| -> Vec<String> {
        r.superopts
            .split(',')
            .filter_map(|o| keys.iter().find_map(|k| o.strip_prefix(k)))
            .flat_map(overlay_layer_paths)
            .collect()
    };
    let mut lower = layers(&["lowerdir=", "lowerdir+="]);
    // HyperOS mounts its own mi_ext overlays from /, with the bottom layer as `system_ext/app`.
    if lower.last().is_some_and(|d| r.target.strip_prefix("/").is_ok_and(|t| t == Path::new(d))) {
        lower.pop();
    }
    lower
        .into_iter()
        .chain(layers(&["datadir+=", "upperdir=", "workdir="]))
        .find(|d| !layer_is_rom(d, rows, data_dev, backing))
}

/// One option's layers. A colon inside a layer is escaped: as `\072`, or as the `\:` it was
/// mounted with, which reads `\134:` here.
fn overlay_layer_paths(v: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for part in v.split(':') {
        if let Some(esc) = cur.strip_suffix("\\134") {
            cur = format!("{esc}:{part}");
            continue;
        }
        if !cur.is_empty() {
            out.push(unescape(&cur));
        }
        cur = part.to_string();
    }
    if !cur.is_empty() {
        out.push(unescape(&cur));
    }
    out
}

/// A layer on a ROM path, or on a read-only block partition mounted elsewhere (an OEM
/// partition such as /mi_ext), or on a read-only loop image of a ROM file. Not /data, a
/// tmpfs, a ramdisk or any other loop image: those are what a module stages a tree on.
fn layer_is_rom(
    d: &str,
    rows: &[MountRow],
    data_dev: Option<&str>,
    backing: &dyn Fn(&str) -> Option<String>,
) -> bool {
    if d == "/data" || d.starts_with("/data/") {
        return false;
    }
    if on_rom_path(d) {
        return true;
    }
    let p = Path::new(d);
    // The deepest mount holding it; max_by_key takes the last of equals, the one on top.
    let Some(m) = rows
        .iter()
        .filter(|r| p.starts_with(&r.target))
        .max_by_key(|r| r.target.as_os_str().len())
    else {
        return false;
    };
    let ro = m.superopts.split(',').next() == Some("ro");
    if is_loop_dev(&m.dev) {
        return ro && backing(&m.source).is_some_and(|f| on_rom_path(&f));
    }
    m.dev.split(':').next().is_some_and(|major| major != "0")
        && data_dev != Some(m.dev.as_str())
        && ro
}

pub(crate) fn foreign_rom_mounts(rows: &[MountRow]) -> Vec<String> {
    foreign_rom_rows(rows).into_iter().map(|(h, _)| h).collect()
}

pub(crate) fn rom_image_mounts(rows: &[MountRow]) -> Vec<String> {
    foreign_rom_rows(rows).into_iter().filter(|(_, img)| *img).map(|(h, _)| h).collect()
}

pub(crate) fn rom_tmpfs_target(line: &str) -> Option<PathBuf> {
    let (pre, post) = line.split_once(" - ")?;
    if post.split_whitespace().next()? != "tmpfs" {
        return None;
    }
    let target = pre.split_whitespace().nth(4)?;
    on_rom_path(target).then(|| PathBuf::from(unescape(target)))
}

pub(crate) fn boot_id() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn dir_is_empty(p: &Path) -> Option<bool> {
    fs::read_dir(p).ok().map(|mut e| e.next().is_none())
}

/// A directory bind whose source carries no file anywhere: it hides what the ROM ships at the
/// target rather than serving anything, so absorbing it means emptying the directory, not
/// injecting the nothing it contains.
pub(crate) fn is_hiding_bind(source: &Path) -> bool {
    source.is_dir() && tree_has_no_files(source, TREE_SCAN_DEPTH)
}

fn tree_has_no_files(p: &Path, depth: u32) -> bool {
    if depth == 0 {
        return false;
    }
    let Ok(entries) = fs::read_dir(p) else {
        return false;
    };
    for e in entries.flatten() {
        match e.file_type() {
            Ok(ft) if ft.is_dir() => {
                if !tree_has_no_files(&e.path(), depth - 1) {
                    return false;
                }
            }
            Ok(_) => return false,
            Err(_) => return false,
        }
    }
    true
}

/// What an empty-directory takeover replaces, which also decides whose mount it may pop.
#[derive(Clone, Copy)]
enum Takeover {
    RomTmpfs,
    EmptyBind,
}

impl Takeover {
    fn label(self) -> &'static str {
        match self {
            Takeover::RomTmpfs => "a tmpfs",
            Takeover::EmptyBind => "an empty directory bind",
        }
    }
}

fn take_over_empty_dir(
    nm: &Nm,
    target: &Path,
    record: &mut Vec<TmpfsHide>,
    durable: &[String],
    boot: &str,
    kind: Takeover,
    pops: usize,
) -> bool {
    let from = kind.label();
    let t_str = target.to_string_lossy().into_owned();
    // Ask whether we may hide this BEFORE unmounting it. can_whiteout refuses a bare
    // partition root, and a tmpfs on one reaches here - so validating afterwards
    // destroyed the module's hide and then declined to replace it, leaving the stock
    // tree exposed for the rest of the session.
    if let Err(e) = crate::whiteout::validate(&t_str) {
        eprintln!(
            "nomount: leaving the mount on {t_str} alone - it cannot be hidden afterwards: {e:#}"
        );
        return false;
    }
    let was_durable = durable.contains(&t_str);
    let ours = was_durable || record.iter().any(|e| e.target == target);
    if ours {
        let _ = nm.del_any(target);
    }
    pop_owned_with(target, pops, matches!(kind, Takeover::RomTmpfs));
    if still_mounted(target) {
        eprintln!(
            "nomount: {} still has a mount on it after the unmount - leaving it for the \
             next pass",
            target.display()
        );
        return false;
    }
    if was_durable {
        match crate::whiteout::forget_locked(&t_str) {
            Ok(_) => println!(
                "moved {t_str} out of whiteouts.txt into absorb's own list: it came from \
                 {from}, so it should stop hiding when that does"
            ),
            Err(e) => {
                let rehidden = nm.whiteout(target).is_ok();
                eprintln!(
                    "nomount: {t_str} is still in whiteouts.txt ({e:#}) - not recording it \
                     in absorb's list too, because a path on both lists is hidden forever; {}",
                    if rehidden {
                        "its durable whiteout is back in place"
                    } else {
                        "re-applying its durable whiteout failed too, so it is visible this session"
                    }
                );
                return false;
            }
        }
    }
    match nm.whiteout(target) {
        Ok(()) => {
            match record.iter_mut().find(|e| e.target == target) {
                Some(e) => {
                    e.seen_boot = boot.to_string();
                    e.durable |= was_durable;
                }
                None => record.push(TmpfsHide {
                    target: target.to_path_buf(),
                    seen_boot: boot.to_string(),
                    durable: was_durable,
                }),
            }
            if !set_absorbed_tmpfs(record) && was_durable {
                // Not recorded: it goes back on the user's own list, and only there.
                if hand_back_durable(target) {
                    record.retain(|e| e.target != target);
                }
                return false;
            }
            true
        }
        Err(e) => {
            eprintln!("nomount: {} unmounted but the whiteout failed: {e:#}", target.display());
            // The durable entry was removed above so absorb could take the hide over, and the
            // record push only happens in the Ok arm - so without this the path is on NEITHER
            // list: visible now, and nothing re-applies it on the next boot either. An
            // operator-authored hide must not evaporate because absorb's replacement failed.
            if was_durable {
                match crate::whiteout::relist_locked(&t_str) {
                    Ok(_) => eprintln!(
                        "nomount: {t_str} is back in whiteouts.txt, so the next boot re-applies it"
                    ),
                    Err(e2) => eprintln!(
                        "nomount: {t_str} could NOT be put back in whiteouts.txt ({e2:#}) - it is \
                         on neither list now and stops being hidden; re-add it with \
                         `nomount whiteout add {t_str}`"
                    ),
                }
            }
            false
        }
    }
}

/// One row of absorb's ROM-directory hide record.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TmpfsHide {
    pub target: PathBuf,
    /// Boot id when the module's mount there was last seen, or taken down by the boot pass.
    pub seen_boot: String,
    /// The row came out of whiteouts.txt: when it expires it goes back there, not away.
    pub durable: bool,
}

pub(crate) fn read_absorbed_tmpfs() -> std::io::Result<Vec<TmpfsHide>> {
    match fs::read_to_string(ABSORBED_TMPFS_LIST) {
        Ok(s) => Ok(parse_tmpfs_record(&s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

pub(crate) fn read_absorbed_tmpfs_targets() -> std::io::Result<HashSet<PathBuf>> {
    Ok(read_absorbed_tmpfs()?.into_iter().map(|e| e.target).collect())
}

fn parse_tmpfs_record(body: &str) -> Vec<TmpfsHide> {
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut f = l.splitn(3, '\t');
            TmpfsHide {
                target: PathBuf::from(f.next().unwrap_or_default().trim()),
                seen_boot: f.next().map(|b| b.trim().to_string()).unwrap_or_default(),
                durable: f.next().is_some_and(|d| d.trim() == "durable"),
            }
        })
        .collect()
}

fn tmpfs_entry_lives(seen_now: bool, seen_boot: &str, boot: &str, mounted: bool) -> bool {
    seen_now || mounted || seen_boot.is_empty() || seen_boot == boot
}

fn absorbed_tmpfs_body(entries: &[TmpfsHide]) -> String {
    let mut body = String::from(
        "# ROM directories absorb empties in place of a module's tmpfs or empty-dir bind.\n\
         # <target>\\t<boot id when that mount was last seen> -- absorb re-derives this\n\
         # from the live mount table every boot and drops an entry whose mount is gone,\n\
         # so uninstalling the owning module restores the directory. Not hand-edited:\n\
         # a hide you want to keep belongs in whiteouts.txt. A third column `durable`\n\
         # marks a row taken from whiteouts.txt, which goes back there when it expires.\n",
    );
    for TmpfsHide { target: t, seen_boot: boot, durable } in entries {
        if let Err(why) = crate::mount::path_is_representable(t) {
            eprintln!(
                "nomount: not recording the ROM-tmpfs takeover of {}: {why}",
                t.display()
            );
            continue;
        }
        body.push_str(&t.to_string_lossy());
        body.push('\t');
        body.push_str(boot);
        if *durable {
            body.push_str("\tdurable");
        }
        body.push('\n');
    }
    body
}

/// The boot pass took down a mount the module re-made this boot, so the module is still
/// there: stamp the row with this boot, or absorb reads it as gone and expires the hide.
fn restamp_tmpfs_hide(e: &mut TmpfsHide, boot: &str) -> bool {
    if e.seen_boot == boot {
        return false;
    }
    e.seen_boot = boot.to_string();
    true
}

fn set_absorbed_tmpfs(entries: &[TmpfsHide]) -> bool {
    if let Some(d) = Path::new(ABSORBED_TMPFS_LIST).parent() {
        let _ = fs::create_dir_all(d);
    }
    let body = absorbed_tmpfs_body(entries);
    if let Err(e) = crate::statefile::write_atomic(ABSORBED_TMPFS_LIST, &body) {
        eprintln!("nomount: could not record the ROM tmpfs takeovers: {e:#}");
        return false;
    }
    true
}

/// `mounted` is the live mount-point set, so this pass obeys the same rule as every other
/// whiteout in `run_mount`: never hide a path that still carries a mount. It used to call
/// `nm.whiteout` straight after `validate`, with no mount check at all -- and whiteouting
/// over a live tmpfs leaves its row in every app's mountinfo with no path resolving to it,
/// which is exactly the residue the rest of this file exists to avoid.
/// (re-applied, failed), so the boot summary counts what it could not restore.
pub fn reapply_tmpfs_whiteouts(
    nm: &Nm,
    mounted: &std::collections::HashSet<PathBuf>,
) -> (u32, u32) {
    let mut n = 0u32;
    let mut record = match read_absorbed_tmpfs() {
        Ok(v) => v,
        Err(e) => {
            eprintln!(
                "nomount: could not read {ABSORBED_TMPFS_LIST} ({e}) -- NO recorded ROM-directory \
                 hide was re-applied, so every one of them is visible this session"
            );
            return (0, 1);
        }
    };
    let (skips, _, skips_unreadable) = skip_list();
    if skips_unreadable {
        return (0, record.len() as u32);
    }
    let mut failed = 0u32;
    let boot = boot_id();
    let mut restamped = false;
    let rows = read_mountinfo(MOUNTINFO).unwrap_or_default();
    for e in record.iter_mut() {
        let t = e.target.clone();
        if crate::whiteout::validate(&t.to_string_lossy()).is_err() {
            eprintln!("nomount: skipping invalid ROM-tmpfs entry {}", t.display());
            continue;
        }
        // Opted out since it was recorded. Left mounted and unstamped, so absorb releases
        // the row, or expires it once the module stops mounting there.
        if opted_out(&rows, &t, &skips) {
            continue;
        }
        let remade = still_mounted(&t);
        match clear_rom_tmpfs(mounted, &t) {
            TmpfsClear::Cleared => {}
            TmpfsClear::Kept => continue,
            TmpfsClear::Failed => {
                failed += 1;
                continue;
            }
        }
        if let (true, Some(b)) = (remade, boot.as_deref()) {
            restamped |= restamp_tmpfs_hide(e, b);
        }
        if let Err(e) = nm.whiteout(&t) {
            eprintln!(
                "nomount: could not re-apply the ROM-directory hide on {} ({e:#}) -- it is \
                 visible this session",
                t.display()
            );
            failed += 1;
        } else {
            n += 1;
        }
    }
    if restamped {
        set_absorbed_tmpfs(&record);
    }
    if failed > 0 {
        eprintln!("nomount: {failed} recorded ROM-directory hide(s) could not be re-applied");
    }
    (n, failed)
}

/// Whether absorb-skip.txt names `t`, or the module whose bind is on it now.
fn opted_out(rows: &[MountRow], t: &Path, skips: &[String]) -> bool {
    let roots = fs_roots(rows);
    is_skipped(Path::new("/"), t, skips)
        || rows
            .iter()
            .filter(|r| r.target == t)
            .filter_map(|r| source_of(r, &roots))
            .any(|s| is_skipped(&s, t, skips))
}

#[derive(Default)]
struct TmpfsPass {
    done: u32,
    failed: u32,
    leaked: u32,
    declined: u32,
}

fn absorb_rom_tmpfs(dry_run: bool, early: bool) -> TmpfsPass {
    let mut st = TmpfsPass::default();
    let Ok(raw) = fs::read(MOUNTINFO) else { return st };
    let (skips, _, skips_unreadable) = skip_list();
    // This pass unmounts a ROM tmpfs and replaces it with a whiteout, which nothing in the
    // session undoes. Running it against a skip list we could not read means ignoring
    // every opt-out the user wrote.
    if skips_unreadable {
        st.failed += 1;
        return st;
    }
    let nm = Nm::new();
    let Some(boot) = boot_id() else {
        eprintln!(
            "nomount: cannot read this boot's id -- skipping the ROM-tmpfs pass rather than \
             recording takeovers with no stamp, which are never expired (a permanent hide)"
        );
        return st;
    };
    let mut record = match read_absorbed_tmpfs() {
        Ok(v) => v,
        Err(e) => {
            eprintln!(
                "nomount: could not read {ABSORBED_TMPFS_LIST} ({e}) -- not touching the \
                 ROM-tmpfs takeovers this pass; rewriting from an empty read would un-hide \
                 every one of them"
            );
            return st;
        }
    };
    let durable = crate::whiteout::read().unwrap_or_default();
    let table = parse_mountinfo_bytes(&raw);
    let mut seen: HashSet<PathBuf> = HashSet::new();
    for target in raw
        .split(|b| *b == b'\n')
        .filter_map(|l| std::str::from_utf8(l).ok())
        .filter_map(rom_tmpfs_target)
    {
        // `/` as the source, because a tmpfs has none: it serves content from nowhere, so
        // there is nothing to attribute it to a module with. That means only the
        // `/`-prefixed TARGET keys in absorb-skip.txt can match here -- a module-id entry
        // (the documented form, and what someone writes to keep absorb off their module)
        // never covers a tmpfs that module mounted, and `is_hook_framework` cannot shield
        // one either. Honouring an id here needs the mount attributed to a module first,
        // which mountinfo does not carry for a tmpfs.
        if is_skipped(Path::new("/"), &target, &skips) {
            if let Some(durable) = record.iter().find(|e| e.target == target).map(|e| e.durable) {
                if dry_run {
                    println!(
                        "would release the hide on {} (now on the opt-out list)",
                        target.display()
                    );
                } else {
                    if !release_rule(&nm, &target) {
                        eprintln!(
                            "nomount: the hide on {} could not be released - trying again on the next pass",
                            target.display()
                        );
                        st.failed += 1;
                        continue;
                    }
                    record.retain(|e| e.target != target);
                    println!(
                        "released the hide on {} (now on the opt-out list)",
                        target.display()
                    );
                    if durable {
                        hand_back_durable(&target);
                    }
                }
            }
            println!("skipping the tmpfs over {} (opt-out list)", target.display());
            st.declined += 1;
            continue;
        }
        if let Err(why) = crate::mount::path_is_representable(&target) {
            eprintln!(
                "nomount: LEAK the tmpfs over {} stays mounted: {why}, so absorb cannot record \
                 the takeover and will not make one it could never expire",
                target.display()
            );
            st.leaked += 1;
            continue;
        }
        let t_str = target.to_string_lossy().into_owned();
        let was_durable = durable.contains(&t_str);
        let ours = was_durable || record.iter().any(|e| e.target == target);
        match dir_is_empty(&target) {
            Some(true) => {}
            None if ours => {}
            other => {
                eprintln!(
                    "nomount: LEAK the tmpfs over {} stays mounted: it {} so it is not the \
                     \"make this directory look empty\" trick a whiteout can replace -- \
                     converting it would hide content the owning module is serving",
                    target.display(),
                    if other.is_some() { "has files in it" } else { "cannot be read" }
                );
                st.leaked += 1;
                continue;
            }
        }
        if !early && !runtime_droppable(&target, &[]) {
            eprintln!(
                "nomount: deferring the tmpfs over {} to the early pass: it is on a my_* \
                 partition, and unmounting one of those on a live system has rebooted a device",
                target.display()
            );
            st.leaked += 1;
            continue;
        }
        if let Some(a) = foreign_ancestor(&table, &target) {
            eprintln!(
                "nomount: LEAK the tmpfs over {} stays mounted: {} is mounted above it, so the \
                 whiteout would resolve through that mount and land on the mounted tree instead \
                 of the ROM",
                target.display(),
                a.display()
            );
            st.leaked += 1;
            continue;
        }
        if dry_run {
            println!("would empty {} mountlessly (tmpfs -> whiteout)", target.display());
            st.done += 1;
            continue;
        }
        seen.insert(target.clone());
        if take_over_empty_dir(&nm, &target, &mut record, &durable, &boot, Takeover::RomTmpfs, 1) {
            st.done += 1;
        } else {
            st.failed += 1;
        }
    }
    if dry_run {
        return st;
    }
    let mut expired = 0u32;
    let mounted = mounted_targets();
    record.retain(|e| {
        let t = &e.target;
        let is_mounted = mounted.as_ref().is_none_or(|m| m.contains(t));
        if tmpfs_entry_lives(seen.contains(t), &e.seen_boot, &boot, is_mounted) {
            return true;
        }
        expired += 1;
        if e.durable {
            // Nothing mounts there now, so the engine's whiteout stays as the user's own hide.
            return !hand_back_durable(t);
        }
        if !release_rule(&nm, t) {
            expired -= 1;
            eprintln!("nomount: {} could not be restored - trying again on the next pass", t.display());
            return true;
        }
        println!(
            "restored {}: nothing mounts a tmpfs there any more, so it is no longer hidden",
            t.display()
        );
        false
    });
    if expired > 0 || !seen.is_empty() || !record.is_empty() {
        set_absorbed_tmpfs(&record);
    }
    st
}

/// A row absorb took from whiteouts.txt outlived the mount it replaced: put it back there.
fn hand_back_durable(t: &Path) -> bool {
    match crate::whiteout::relist_locked(&t.to_string_lossy()) {
        Ok(_) => {
            println!(
                "{} is back in whiteouts.txt: absorb took it over from there, and the mount \
                 that made absorb hide it is gone",
                t.display()
            );
            true
        }
        Err(e) => {
            eprintln!(
                "nomount: could not put {} back in whiteouts.txt ({e:#}) - keeping it in \
                 absorb's list so it stays hidden",
                t.display()
            );
            false
        }
    }
}

fn merge_absorbed(all: &mut Vec<(PathBuf, PathBuf)>, fresh: Vec<(PathBuf, PathBuf)>) {
    for p in fresh {
        match all.iter_mut().find(|(t, _)| *t == p.0) {
            Some(slot) => slot.1 = p.1,
            None => all.push(p),
        }
    }
}

pub fn run_absorb(dry_run: bool, include_dirs: bool, early: bool, late: bool, auto: bool) -> Result<()> {
    let _pass = if dry_run { None } else { crate::mount::pass_lock() };
    let nm = Nm::new();
    let engine_v = nm
        .version()
        .context("hookless NoMount engine not responding")?;

    // NEITHER half of this pass may run against an opt-out list we could not read. absorb
    // unmounts and whiteouts, and nothing in the session undoes either, so the documented
    // invariant on skip_list() is that an unreadable list abandons the pass rather than
    // treating it as empty. absorb_rom_tmpfs honoured that on its own; survey_of read the
    // same flag and dropped it on the floor, so the bind half went on to unmount and hide
    // paths the operator had opted out of.
    let (_, _, skips_unreadable) = skip_list();
    if skips_unreadable {
        anyhow::bail!(
            "the absorb opt-out list exists but could not be read - this pass is abandoned \
             rather than absorbing as though you had opted nothing out"
        );
    }

    let on = auto_takeover()?;

    if !dry_run {
        prune_absorbed_record(early);
        drop_shadowed_rows(&nm);
    }

    if !dry_run {
        // Off, an automatic pass serves nothing again, even if the record outlived the switch.
        let reserved = if auto && !on { 0 } else { reapply_absorbed(&nm, early) };
        if reserved > 0 {
            println!("re-served {reserved} recorded APK rule(s)");
        }
        let (updated, stale) = refresh_app_apks(&nm);
        if updated > 0 || stale > 0 {
            println!(
                "dropped {updated} APK rule(s) for an updated app, {stale} for an uninstalled app"
            );
        }
    }
    if auto && !on {
        println!(
            "nomount absorb: off - other modules' mounts are left alone, and apps can see them"
        );
        return Ok(());
    }
    if !on {
        println!("taking over is off for the automatic passes, so what this takes over lasts until the reboot");
    }
    let tmpfs = absorb_rom_tmpfs(dry_run, early);
    let surveyed = survey()?;
    if !dry_run {
        if let Ok(record) = read_absorbed_pairs() {
            note_seen(&sighted(&record, &surveyed));
        }
    }
    let rows = read_mountinfo(MOUNTINFO).unwrap_or_default();
    let aliases = mount_aliases(&rows);
    // tmpfs.failed is already reported in the summary's failed total, and it does NOT mean the
    // mount survived: take_over_empty_dir also fails when the unmount worked and the whiteout
    // did not. Counting it here both double-reported it and claimed "still mounted" for a path
    // that may well be gone. tmpfs.leaked is the count that really is still mounted.
    let (mut leaking, mut declined) = (tmpfs.leaked, tmpfs.declined);
    let imaged: Vec<String> = rom_image_mounts(&rows);
    for h in &imaged {
        leaking += 1;
        eprintln!(
            "nomount: LEAK {h} is an image mounted over a ROM partition: absorb cannot \
             re-serve it (there is no file source to inject), so it stays visible in every \
             app's mount table. Remove it from the owning module."
        );
    }
    for s in &surveyed {
        if matches!(s.disposition, Disposition::Declined(_)) {
            declined += 1;
        }
        match &s.disposition {
            Disposition::Absorb => {}
            Disposition::Redundant if early || runtime_droppable(&s.target, &aliases) => println!(
                "redundant {} <- {} (already served by an injection; unmounting only)",
                s.target.display(),
                s.source.display()
            ),
            Disposition::Redundant => {
                leaking += 1;
                eprintln!(
                    "nomount: LEAK {} <- {} is redundant (its content is already injected) but stays mounted: re-asserting a my_* rule at runtime has rebooted a device, and unmounting without that re-assert reverts the path to the stock file. Delete the bind from the owning module's post-fs-data.sh instead - the next boot then serves it by injection with nothing to absorb",
                    s.target.display(),
                    s.source.display()
                );
            }
            Disposition::Shadowed(w) if early || runtime_droppable(&s.target, &aliases) => {
                println!(
                    "unused {} <- {} ({} ships this file, so the one from {} is not used)",
                    s.target.display(),
                    s.source.display(),
                    w.by,
                    w.own
                )
            }
            Disposition::Shadowed(w) => {
                leaking += 1;
                eprintln!(
                    "nomount: LEAK {} <- {} stays mounted: a my_* path cannot be changed on a \
                     running system. {} ships the same file, so remove the mount from one of the \
                     two modules",
                    s.target.display(),
                    s.source.display(),
                    w.by
                );
            }
            Disposition::Declined(Declined::Framework(id)) => println!(
                "skipping {} ({id} is a hook framework)",
                s.target.display()
            ),
            Disposition::Declined(Declined::Listed(from)) => {
                println!("skipping {} (listed in {from})", s.target.display())
            }
            Disposition::Declined(Declined::HooksElsewhere(id)) => println!(
                "skipping {} ({id} hooks a known path elsewhere, so all of its mounts are left alone)",
                s.target.display()
            ),
            Disposition::Declined(Declined::MustBind) => println!(
                "skipping {} (my_* is served by a real bind; injecting one bootloops zygote)",
                s.target.display()
            ),
            Disposition::Leaking(APP_MOUNT_LEFT) => {
                declined += 1;
                println!("skipping {} ({APP_MOUNT_LEFT})", s.target.display());
            }
            Disposition::Leaking(why) => {
                leaking += 1;
                eprintln!(
                    "nomount: LEAK {} <- {} stays mounted and is visible to any app: {why}",
                    s.target.display(),
                    s.source.display()
                );
            }
        }
    }

    let mut elsewhere_dropped = 0u32;
    let elsewhere = survey_elsewhere().unwrap_or_else(|e| {
        eprintln!("nomount: absorb: other mount namespaces were not surveyed: {e:#}");
        Vec::new()
    });
    let mut droppable: HashMap<String, HashSet<(PathBuf, PathBuf)>> = HashMap::new();
    for e in &elsewhere {
        if droppable_elsewhere(&e.mount.disposition, &e.mount.target, &aliases, early) {
            droppable
                .entry(e.pid.clone())
                .or_default()
                .insert((e.mount.target.clone(), e.mount.source.clone()));
        }
    }
    for e in elsewhere {
        if matches!(e.mount.disposition, Disposition::Leaking(APP_MOUNT_LEFT)) {
            declined += 1;
            println!("skipping {} in {} ({APP_MOUNT_LEFT})", e.mount.target.display(), e.seen_in);
            continue;
        }
        // Zygote's namespace is the one every app inherits, so a bind there is in every app's
        // own mount table no matter how clean ours is. Only a mount a live injection already
        // serves can be dropped from it: unmounting anything else would take away content the
        // owning module is the only source of.
        let set = droppable.get(&e.pid);
        let pair = (e.mount.target.clone(), e.mount.source.clone());
        if let Some(set) = set.filter(|s| s.contains(&pair)) {
            let clear = || {
                let rows = read_mountinfo(&format!("/proc/{}/mountinfo", e.pid)).ok()?;
                elsewhere_pops(&rows, &e.mount.target, set)
            };
            if dry_run && clear().is_some() {
                println!(
                    "would drop redundant mount {} in {} (already served by an injection)",
                    e.mount.target.display(),
                    e.seen_in
                );
                elsewhere_dropped += 1;
                continue;
            }
            if !dry_run && drop_elsewhere(&e.pid, &e.mount.target, set) {
                println!(
                    "dropped redundant mount {} in {} (already served by an injection)",
                    e.mount.target.display(),
                    e.seen_in
                );
                elsewhere_dropped += 1;
                continue;
            }
        }
        leaking += 1;
        eprintln!(
            "nomount: LEAK {} <- {} is mounted in {} but not in our namespace: absorb \
             cannot see or unmount it (replicated with nsenter)",
            e.mount.target.display(),
            e.mount.source.display(),
            e.seen_in
        );
    }
    if elsewhere_dropped > 0 {
        println!(
            "nomount absorb: {elsewhere_dropped} mount(s) dropped from another namespace - an \
             app already running keeps the copy it forked with until it is restarted"
        );
    }

    let mut deferred = 0usize;
    let mut binds: HashSet<(PathBuf, PathBuf)> = HashSet::new();
    let cands: Vec<Candidate> = surveyed
        .into_iter()
        .filter(|s| match s.disposition {
            Disposition::Absorb => {
                if early || runtime_droppable(&s.target, &aliases) {
                    true
                } else {
                    deferred += 1;
                    false
                }
            }
            Disposition::Redundant | Disposition::Shadowed(_) => {
                early || runtime_droppable(&s.target, &aliases)
            }
            _ => false,
        })
        .map(|s| Candidate {
            redundant: !matches!(s.disposition, Disposition::Absorb),
            shadow: match s.disposition {
                Disposition::Shadowed(w) => Some(w),
                _ => None,
            },
            target: s.target,
            source: s.source,
        })
        .filter(|c| binds.insert((c.target.clone(), c.source.clone())))
        .collect();
    if deferred > 0 {
        println!(
            "nomount absorb: {deferred} my_* mount(s) deferred to the pre-zygote pass \
             (absorbing them on a live system has rebooted a device); they are taken at the \
             next boot if the my_hookless trial is enabled"
        );
    }
    if cands.is_empty() {
        if tmpfs.done > 0 || tmpfs.failed > 0 {
            println!(
                "nomount absorb: {} ROM director(ies) emptied mountlessly ({} failed)",
                tmpfs.done, tmpfs.failed
            );
        }
        match (leaking + deferred as u32, declined) {
            (0, 0) => println!("nomount absorb: nothing mounted over the ROM (posture clean)"),
            (0, d) => println!(
                "nomount absorb: nothing to absorb; {d} mount(s) left by design and still visible"
            ),
            (n, d) => println!(
                "nomount absorb: nothing to absorb, but {n} foreign mount(s) remain, \
                 plus {d} more left by design - the posture is not clean"
            ),
        }
        // Here too: a module that stopped binding is exactly what leaves nothing to absorb.
        if late && !dry_run {
            expire_unseen(&nm);
        }
        return Ok(());
    }

    let (mut done, mut failed, mut skipped_dirs) = (0u32, 0u32, 0u32);
    let (mut emptied, mut would_empty) = (0u32, 0u32);
    // An empty directory bind is hidden the same way a module's tmpfs over a ROM directory is:
    // unmount, then whiteout, with a record absorb can expire when the module stops binding.
    // Refuse the takeover outright if that record cannot be read, rather than hiding a
    // directory with nothing to un-hide it later.
    let mut hide_state = match (read_absorbed_tmpfs(), boot_id()) {
        (Ok(r), Some(b)) => Some((r, crate::whiteout::read().unwrap_or_default(), b)),
        (Err(e), _) => {
            eprintln!(
                "nomount: could not read {ABSORBED_TMPFS_LIST} ({e}) - leaving every empty \
                 directory bind mounted this pass"
            );
            None
        }
        (_, None) => {
            eprintln!(
                "nomount: cannot read this boot's id - leaving every empty directory bind \
                 mounted this pass rather than recording a hide that is never expired"
            );
            None
        }
    };
    let (mut dropped, mut held) = (0u32, 0u32);
    let (live_map, live_scopes) = live_injects(&nm).context(
        "cannot read the live rules - absorbing now would re-add over rules it cannot see",
    )?;
    let mut reasserted: HashSet<PathBuf> = HashSet::new();
    let mut stacks: HashSet<PathBuf> = HashSet::new();
    let mut fresh = Served::default();
    let mut record = read_absorbed_pairs().with_context(|| {
        format!("could not read {ABSORBED_LIST}, so nothing taken over now could be recorded - module binds are left as they are")
    })?;
    for c in &cands {
        if stacks.contains(&c.target) {
            held += 1;
            continue;
        }
        let is_dir_bind = c.source.is_dir();
        let (at, serves) = match &c.shadow {
            Some(w) => (w.at.clone(), &w.serves),
            None if c.redundant => (servable(&c.target, &aliases), &c.source),
            None => (c.target.clone(), &c.source),
        };
        let pops = match live_unmounts_needed(&c.target, &c.source, &at, &binds) {
            Ok(n) => n,
            Err(h @ Hold::Covered(_)) => {
                println!(
                    "leaving {} <- {} mounted for now: {}",
                    c.target.display(),
                    c.source.display(),
                    h.why()
                );
                held += 1;
                continue;
            }
            Err(h) => {
                eprintln!(
                    "nomount: LEAK {} <- {} stays mounted: {}",
                    c.target.display(),
                    c.source.display(),
                    h.why()
                );
                leaking += 1;
                held += 1;
                continue;
            }
        };
        if pops > 1 {
            stacks.insert(c.target.clone());
        }
        if let Some(why) = apk_scope_blocks(&c.target, engine_v) {
            eprintln!(
                "nomount: LEAK {} <- {} stays mounted: {why}, so the APK could not be \
                 re-served after the unmount",
                c.target.display(),
                c.source.display()
            );
            leaking += 1;
            held += 1;
            continue;
        }
        if c.redundant {
            if dry_run {
                println!(
                    "would drop redundant mount {} <- {}",
                    c.target.display(),
                    c.source.display()
                );
                dropped += 1;
                continue;
            }
            pop_owned(&c.target, pops);
            if still_mounted(&c.target) {
                eprintln!(
                    "nomount: redundant {} still has a mount on it after the unmount - \
                     leaving it for the next pass",
                    c.target.display()
                );
                failed += 1;
                continue;
            }
            if !reasserted.insert(at.clone()) {
                continue;
            }
            dropped += 1;
            let mut refreshed = Served::default();
            let mut refused = 0u32;
            // A rule added while the mount was up can miss the file under it, and a stock file of
            // the same length would pass for the served one. Excluded apps read that file, and
            // what they get cannot be compared from here.
            // An app's APK is left to `inject`, which knows whose exclusions its rule has.
            if live_map.get(&at) == Some(serves)
                && !is_dir_bind
                && !is_app_apk(&at)
                && crate::mount::absorb_refusal(serves).is_none()
                && (live_scopes.get(&at).is_some_and(|d| !d.is_empty()) || !same_bytes(&at, serves))
            {
                failed += u32::from(!refresh_rule(&nm, &at, serves));
                continue;
            }
            let fails =
                inject(&nm, serves, &at, &mut refreshed, &live_map, &live_scopes, &mut refused);
            if fails > 0 {
                eprintln!(
                    "nomount: {} unmounted but re-asserting {fails} of its rule(s) failed - that content may have reverted to the stock file",
                    c.target.display()
                );
                failed += 1;
            }
            continue;
        }
        if dry_run {
            if is_hiding_bind(&c.source) {
                println!(
                    "would empty {} mountlessly (empty directory bind -> whiteout)",
                    c.target.display()
                );
                would_empty += 1;
            } else if is_dir_bind && !include_dirs {
                println!(
                    "would skip directory bind {} <- {} (needs --include-dirs)",
                    c.target.display(), c.source.display()
                );
                skipped_dirs += 1;
            } else {
                println!("would absorb {} <- {}", c.target.display(), c.source.display());
            }
            continue;
        }
        if is_dir_bind && !include_dirs && !is_hiding_bind(&c.source) {
            println!(
                "skipping directory bind {} <- {} (use --include-dirs; injection would \
                 snapshot the listing and miss files added later)",
                c.target.display(), c.source.display()
            );
            skipped_dirs += 1;
            continue;
        }
        if c.source.join(".replace").exists() {
            // The planner expands .replace into whiteouts for the stock siblings; absorb
            // has no such step, so serving the module's files here brings back exactly
            // the stock entries the marker exists to hide.
            leaking += 1;
            eprintln!(
                "nomount: LEAK {} <- {} stays mounted: its source carries a .replace, and \
                 absorbing it would serve the module's files while the stock siblings it \
                 hides come back",
                c.target.display(),
                c.source.display()
            );
            continue;
        }
        if !c.source.exists() {
            leaking += 1;
            eprintln!(
                "nomount: LEAK {} <- {} stays mounted: its source no longer exists, so \
                 absorbing it would drop the content instead of re-serving it",
                c.target.display(),
                c.source.display()
            );
            continue;
        }
        if is_hiding_bind(&c.source) {
            // There is nothing to inject: the bind carries no files, so its whole purpose is
            // to make the ROM directory look empty. Unmounting it and injecting that nothing
            // would hand the ROM's own files straight back - the opposite of what the module
            // does - so it is emptied mountlessly instead.
            let Some((record, durable, boot)) = hide_state.as_mut() else {
                leaking += 1;
                eprintln!(
                    "nomount: LEAK {} <- {} stays mounted: absorb has no record it could \
                     expire, and hiding the directory without one would hide it forever",
                    c.target.display(),
                    c.source.display()
                );
                continue;
            };
            if let Err(why) = crate::mount::path_is_representable(&c.target) {
                leaking += 1;
                eprintln!(
                    "nomount: LEAK {} <- {} stays mounted: {why}, so absorb cannot record the \
                     takeover and will not make one it could never expire",
                    c.target.display(),
                    c.source.display()
                );
                continue;
            }
            if take_over_empty_dir(
                &nm, &c.target, record, durable, boot, Takeover::EmptyBind, pops,
            ) {
                emptied += 1;
            } else {
                failed += 1;
            }
            continue;
        }
        if let Some(why) = serves_nothing(&c.source, &c.target) {
            leaking += 1;
            eprintln!(
                "nomount: LEAK {} <- {} stays mounted: {why}, so unmounting it would only \
                 bring the stock content back",
                c.target.display(),
                c.source.display()
            );
            continue;
        }
        pop_owned(&c.target, pops);
        if still_mounted(&c.target) {
            eprintln!(
                "nomount: {} still has a mount on it after the unmount - leaving it for the \
                 next pass (injecting anyway would strand it in mountinfo)",
                c.target.display()
            );
            failed += 1;
            continue;
        }
        let before = fresh.pairs.len();
        let mut refused = 0u32;
        let fails = inject(&nm, &c.source, &c.target, &mut fresh, &live_map, &live_scopes,
                           &mut refused);
        let served = fresh.pairs.len() - before;
        if served > 0 {
            merge_absorbed(&mut record, fresh.pairs[before..].to_vec());
            record.sort();
            set_absorbed_pairs(&record);
        }
        if served == 0 && fails > 0 {
            if !rebind(&c.source, &c.target) {
                eprintln!(
                    "nomount: {} was unmounted, nothing could be served in its place and the \
                     bind could not be put back - the stock content shows until the next boot",
                    c.target.display()
                );
            }
            failed += 1;
            continue;
        }
        if served == 0 && fails == 0 && refused > 0 {
            // Every entry was refused, so this bind never served anything. Whiteouting the
            // target here would hide the whole ROM directory permanently - and the record
            // re-applies it on every boot. Leak it instead and say so.
            leaking += 1;
            eprintln!(
                "nomount: LEAK {} was unmounted but every entry in it was refused, so the \
                 stock content is visible there",
                c.target.display()
            );
            continue;
        }
        if served == 0 && fails == 0 {
            // The unmount went through but nothing replaced it, so the target is showing the
            // ROM's own content again. Hide it instead of reporting a success that undid the
            // owning module.
            let took = match hide_state.as_mut() {
                Some((rec, durable, boot))
                    if crate::mount::path_is_representable(&c.target).is_ok() =>
                {
                    take_over_empty_dir(&nm, &c.target, rec, durable, boot, Takeover::EmptyBind, 1)
                }
                _ => false,
            };
            if took {
                emptied += 1;
            } else {
                leaking += 1;
                eprintln!(
                    "nomount: {} was unmounted but nothing was injected in its place and it \
                     could not be hidden either - the stock content is visible there",
                    c.target.display()
                );
            }
            continue;
        }
        if fails == 0 {
            done += 1;
        } else {
            eprintln!(
                "nomount: absorb of {} served {served} rule(s), {fails} failed",
                c.target.display()
            );
            failed += 1;
        }
    }
    let rules = fresh.pairs.len() as u32;
    // Seen now: a new source at an old target must not inherit that target's misses.
    if !dry_run {
        note_seen(&fresh.pairs.iter().map(|(t, _)| t.clone()).collect::<Vec<_>>());
        crate::rulestate::replaced(&fresh.held);
    }
    if !dry_run {
        merge_absorbed(&mut record, fresh.pairs);
        record.sort();
        set_absorbed_pairs(&record);
    }
    if late && !dry_run {
        expire_unseen(&nm);
    }

    let leaks = if leaking > 0 {
        format!(", {leaking} not absorbed and still mounted")
    } else {
        String::new()
    };
    let drops = if dropped > 0 {
        format!(", {dropped} redundant mount(s) dropped")
    } else {
        String::new()
    };
    let defer = if deferred > 0 {
        format!(", {deferred} my_* mount(s) deferred and still mounted")
    } else {
        String::new()
    };
    if dry_run {
        println!(
            "nomount absorb: {} mount(s) would be absorbed, {} ROM director(ies) emptied mountlessly, {skipped_dirs} directory bind(s) skipped{drops}{leaks}{defer} (dry run)",
            cands.len() as u32 - skipped_dirs - dropped - would_empty - held,
            tmpfs.done + would_empty
        );
    } else {
        let dirs = if skipped_dirs > 0 {
            format!(", {skipped_dirs} directory bind(s) skipped")
        } else {
            String::new()
        };
        println!(
            "nomount absorb: {done} mount(s) absorbed as {rules} rule(s), {} ROM director(ies) emptied mountlessly, {} failed{dirs}{drops}{leaks}{defer}",
            tmpfs.done + emptied,
            failed + tmpfs.failed
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    /// A module's `mount -t tmpfs tmpfs /system/app/X` has root "/", so the plain ownership
    /// test can never claim it and the takeover built for it always refused. Only the tmpfs
    /// path may own it, and never a tmpfs off the ROM or a mount of another type.
    #[test]
    fn a_module_left_alone_keeps_its_own_empty_dir_bind() {
        let mi = concat!(
            "20 1 254:6 / /data rw - ext4 /dev/block/dm-9 rw\n",
            "40 20 254:6 /adb/modules/mine/empty /product/app/Foo rw - ext4 /dev/block/dm-9 rw\n",
        );
        let rows = parse_mountinfo_bytes(mi.as_bytes());
        let t = Path::new("/product/app/Foo");
        assert!(opted_out(&rows, t, &["mine".to_string()]));
        assert!(opted_out(&[], t, &["/product/app/Foo".to_string()]));
        assert!(!opted_out(&rows, t, &["other".to_string()]));
        assert!(!opted_out(&rows, Path::new("/product/app/Bar"), &["mine".to_string()]));
    }

    #[test]
    fn a_rom_tmpfs_is_owned_only_by_the_tmpfs_takeover() {
        let mi = "77 30 0:99 / /system/app/Bloat rw,relatime - tmpfs tmpfs rw,mode=755\n\
                  78 30 0:98 / /mnt/scratch rw,relatime - tmpfs tmpfs rw\n\
                  79 30 0:97 / /system/etc/x ro,relatime - erofs /dev/block/dm-9 ro\n";
        let rows = super::parse_mountinfo(mi);
        let t = std::path::Path::new("/system/app/Bloat");
        assert_eq!(super::ownership_of(&rows, t), Some((false, 1)));
        assert_eq!(super::ownership_of_with(&rows, t, true), Some((true, 1)));
        let off_rom = std::path::Path::new("/mnt/scratch");
        assert_eq!(super::ownership_of_with(&rows, off_rom, true), Some((false, 1)));
        let other_fs = std::path::Path::new("/system/etc/x");
        assert_eq!(super::ownership_of_with(&rows, other_fs, true), Some((false, 1)));
    }

    /// A module's own overlayfs over a ROM path had root "/", so every mount check passed
    /// and the device read "Fully mountless". The stock OxygenOS /product overlays, which
    /// stack ROM partitions only, must keep passing.
    #[test]
    fn a_module_overlay_on_data_is_a_foreign_rom_mount_and_stock_overlays_are_not() {
        let mi = "20 1 253:5 / /data rw,nosuid - f2fs /dev/block/dm-5 rw,seclabel\n\
                  45 30 0:27 / /product/overlay ro,relatime shared:20 - overlay overlay \
                  ro,seclabel,lowerdir=/my_product/overlay:/product/overlay\n\
                  900 30 0:123 / /system/etc ro,relatime - overlay overlay \
                  ro,seclabel,lowerdir=/data/adb/modules/x/system/etc:/system/etc\n";
        let rows = super::parse_mountinfo(mi);
        assert_eq!(rows[2].superopts, "ro,seclabel,lowerdir=/data/adb/modules/x/system/etc:/system/etc");
        let hits = super::foreign_rom_mounts(&rows);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(hits[0].starts_with("/system/etc "), "{hits:?}");
    }

    /// The same overlay staged off /data: a tmpfs under /mnt, a ramdisk, a loop image.
    /// None of their layers starts with /data/, and each read as stock.
    #[test]
    fn an_overlay_staged_on_scratch_space_is_foreign_and_an_oem_partition_layer_is_not() {
        let mi = "58 1 254:24 / / ro,relatime - erofs /dev/block/dm-24 ro,seclabel\n\
                  20 58 254:86 / /data rw,nosuid - f2fs /dev/block/dm-86 rw,seclabel\n\
                  64 58 0:23 / /mnt rw,nosuid - tmpfs tmpfs rw,seclabel\n\
                  65 64 8:2 / /mnt/vendor/persist rw,nosuid - ext4 /dev/block/sda2 rw,seclabel\n\
                  70 58 254:40 / /mi_ext ro,relatime - erofs /dev/block/dm-40 ro,seclabel\n\
                  80 58 0:60 / /debug_ramdisk rw,relatime - tmpfs magisk rw,seclabel\n\
                  90 64 7:200 / /mnt/img rw,relatime - ext4 /dev/block/loop30 rw,seclabel\n\
                  45 58 0:27 / /product/overlay ro,relatime - overlay overlay \
                  ro,seclabel,lowerdir=/my_product/overlay:/product/overlay\n\
                  46 58 0:28 / /product/app ro,relatime - overlay overlay \
                  ro,seclabel,lowerdir=/mi_ext/product/app:/product/app\n\
                  901 58 0:124 / /system/etc ro,relatime - overlay KSU \
                  ro,seclabel,lowerdir=/mnt/vendor/mountify/system/etc:/system/etc\n\
                  902 58 0:125 / /product/lib ro,relatime - overlay overlay \
                  ro,seclabel,lowerdir=/debug_ramdisk/mm/product/lib:/product/lib\n\
                  903 58 0:126 / /vendor/etc ro,relatime - overlay overlay \
                  ro,seclabel,lowerdir=/mnt/img/vendor/etc:/vendor/etc\n\
                  904 58 0:127 / /odm/etc ro,relatime - overlay overlay \
                  ro,seclabel,lowerdir=/odm/etc,upperdir=/mnt/vendor/persist/u,workdir=/mnt/vendor/persist/w\n";
        let rows = super::parse_mountinfo(mi);
        let hits = super::foreign_rom_mounts(&rows);
        let targets: Vec<&str> = hits.iter().filter_map(|h| h.split(' ').next()).collect();
        assert_eq!(targets, ["/system/etc", "/product/lib", "/vendor/etc", "/odm/etc"], "{hits:?}");

        let layers: Vec<String> = super::foreign_overlays(&rows)
            .into_iter()
            .map(|(_, l)| l.display().to_string())
            .collect();
        assert_eq!(
            layers,
            [
                "/mnt/vendor/mountify/system/etc",
                "/debug_ramdisk/mm/product/lib",
                "/mnt/img/vendor/etc",
                "/mnt/vendor/persist/u"
            ]
        );
    }

    /// OxygenOS 16 OPEX, from an OP13R with no modules: ROM images loop-mounted under
    /// /mnt/opex and laid over /system_ext. A loop image of a /data file stays foreign.
    #[test]
    fn an_overlay_on_a_loop_image_of_a_rom_file_is_stock() {
        let mi = "58 1 254:24 / / ro,relatime - erofs /dev/block/dm-24 ro,seclabel\n\
                  20 58 254:86 / /data rw,nosuid - f2fs /dev/block/dm-86 rw,seclabel\n\
                  62 58 0:23 / /mnt rw,nosuid - tmpfs tmpfs rw,seclabel\n\
                  67 58 254:3 / /system_ext ro,relatime - erofs /dev/block/dm-3 ro,seclabel\n\
                  209 62 7:40 / /mnt/opex/com.oplus.odmf@16007001 ro,nodev,noatime - ext4 /dev/block/loop5 ro,dirsync,seclabel\n\
                  210 62 7:48 / /mnt/img ro,nodev,noatime - ext4 /dev/block/loop6 ro,dirsync,seclabel\n\
                  245 67 0:114 / /system_ext/lib64/oplusex/com.oplus.odmf ro,noatime - overlay overlay \
                  ro,seclabel,lowerdir=/mnt/opex/com.oplus.odmf@16007001/lib64:/system_ext/lib64/oplusex/com.oplus.odmf,override_creds=off\n\
                  246 67 0:115 / /system_ext/etc ro,noatime - overlay overlay \
                  ro,seclabel,lowerdir=/mnt/img/etc:/system_ext/etc\n";
        let rows = super::parse_mountinfo(mi);
        let backing = |src: &str| match src {
            "/dev/block/loop5" => Some("/system_ext/opex/odmf.opex".to_string()),
            "/dev/block/loop6" => Some("/data/local/tmp/img.ext4".to_string()),
            _ => None,
        };
        let hits = super::foreign_rom_rows_with(&rows, &backing);
        let targets: Vec<&str> = hits.iter().filter_map(|(h, _)| h.split(' ').next()).collect();
        assert_eq!(targets, ["/system_ext/etc"], "{hits:?}");
        let layers: Vec<String> = super::foreign_overlays_with(&rows, &backing)
            .into_iter()
            .map(|(_, l)| l.display().to_string())
            .collect();
        assert_eq!(layers, ["/mnt/img/etc"]);
    }

    #[test]
    fn a_rom_file_bound_over_another_rom_file_by_init_is_stock() {
        let mi = "58 1 254:24 / / ro,relatime - erofs /dev/block/dm-24 ro,seclabel\n\
                  20 58 254:86 / /data rw,nosuid - f2fs /dev/block/dm-86 rw,seclabel\n\
                  70 58 254:5 / /odm ro,relatime - erofs /dev/block/dm-5 ro,seclabel\n\
                  71 70 254:5 /overlay/prj_19825/odm/firmware/tfa98xx.cnt /odm/firmware/tfa98xx.cnt ro,relatime - erofs /dev/block/dm-5 ro,seclabel\n\
                  72 58 254:86 /local/tmp/x /product/etc/x rw - f2fs /dev/block/dm-86 rw,seclabel\n\
                  73 58 8:9 /x /product/etc/y rw - ext4 /dev/block/sda9 rw,seclabel\n\
                  74 58 7:8 /x /product/etc/z ro - erofs /dev/block/loop1 ro,seclabel\n\
                  75 58 254:9 /x /product/etc/w ro - erofs /dev/block/dm-9 ro,seclabel\n\
                  76 58 0:40 / /product/etc/t rw - tmpfs tmpfs ro,seclabel\n\
                  77 58 0:40 /x /product/etc/v rw - tmpfs tmpfs ro,seclabel\n\
                  78 58 0:41 / /system_ext ro - tmpfs tmpfs ro,seclabel\n\
                  79 58 0:41 /x /product/etc/u ro - tmpfs tmpfs ro,seclabel\n";
        let rows = super::parse_mountinfo(mi);
        let hits = super::foreign_rom_mounts(&rows);
        let targets: Vec<&str> = hits.iter().filter_map(|h| h.split(' ').next()).collect();
        let foreign = ["/product/etc/x", "/product/etc/y", "/product/etc/z", "/product/etc/w", "/product/etc/v", "/product/etc/u"];
        assert_eq!(targets, foreign, "{hits:?}");
    }

    /// Issue 115, HyperOS on 6.6 with no such module: mi_ext laid over the ROM from /, the ROM
    /// layer relative. Only the bottom layer, naming the target itself, may be relative.
    #[test]
    fn a_relative_bottom_layer_that_names_its_own_target_is_stock() {
        let mi = "38 37 253:10 / / ro,relatime - erofs /dev/block/dm-10 ro,seclabel\n\
                  45 38 253:13 / /mnt/vendor/mi_ext ro,relatime - erofs /dev/block/dm-13 ro,seclabel\n\
                  237 38 253:56 / /data rw,nosuid - f2fs /dev/block/dm-56 rw,seclabel\n\
                  353 38 0:142 / /product/etc/precust_theme rw,relatime - overlay overlay \
                  ro,seclabel,lowerdir=/mnt/vendor/mi_ext/product/etc/precust_theme:product/etc/precust_theme,redirect_dir=on\n\
                  357 38 0:146 / /system_ext/app rw,relatime - overlay overlay \
                  ro,seclabel,lowerdir=/mnt/vendor/mi_ext/system_ext/app:system_ext/app,redirect_dir=on\n\
                  900 38 0:200 / /system/etc ro,relatime - overlay overlay \
                  ro,seclabel,lowerdir=system/etc:/system/etc\n\
                  901 38 0:201 / /system/app ro,relatime - overlay overlay \
                  ro,seclabel,lowerdir=/data/adb/modules/x/system/app:system/app\n\
                  902 38 0:202 / /system/lib ro,relatime - overlay overlay \
                  ro,seclabel,lowerdir=/system/lib:x/system/lib\n\
                  903 38 0:203 / /system/bin ro,relatime - overlay overlay \
                  ro,seclabel,lowerdir=/system/bin,upperdir=system/bin,workdir=/system/w\n";
        let rows = super::parse_mountinfo(mi);
        let layers: Vec<String> = super::foreign_overlays(&rows)
            .into_iter()
            .map(|(r, l)| format!("{} {}", r.target.display(), l.display()))
            .collect();
        assert_eq!(
            layers,
            [
                "/system/etc system/etc",
                "/system/app /data/adb/modules/x/system/app",
                "/system/lib x/system/lib",
                "/system/bin system/bin"
            ]
        );
        assert_eq!(super::foreign_rom_mounts(&rows).len(), 4);
    }

    #[test]
    fn a_survey_without_the_engine_s_rule_list_is_an_error_not_an_empty_list() {
        let d = tempfile::tempdir().unwrap();
        let mi = d.path().join("mountinfo");
        std::fs::write(&mi, "20 1 254:6 / /data rw - ext4 /dev/block/dm-9 rw\n").unwrap();
        let mi = mi.to_str().unwrap();
        // No nm on this host, so the list fails as it does on a device whose engine is wedged.
        let e = super::survey_of(mi).err().expect("an unreadable rule list must not survey");
        assert!(format!("{e:#}").contains("would not list its rules"), "{e:#}");
        assert!(super::survey_with(mi, "").expect("an empty list is a real answer").is_empty());
    }

    #[test]
    fn an_escaped_colon_stays_inside_its_overlay_layer() {
        assert_eq!(super::overlay_layer_paths("/a:/b"), ["/a", "/b"]);
        assert_eq!(super::overlay_layer_paths("/a\\072x:/b"), ["/a:x", "/b"]);
        assert_eq!(super::overlay_layer_paths("/a\\134:x:/b"), ["/a:x", "/b"]);
        assert_eq!(super::overlay_layer_paths("/a\\040b"), ["/a b"]);
    }

    #[test]
    fn an_apk_bind_stays_mounted_where_its_rule_cannot_be_added() {
        use super::apk_blocks;
        let v = crate::nm::caps::UID_SCOPE;
        assert!(apk_blocks(true, Ok(&[10123]), v - 2).is_some(), "scoped add on an old engine");
        assert!(apk_blocks(true, Err("pm failed"), v).is_some(), "unresolvable apkscope");
        assert!(apk_blocks(true, Ok(&[]), v - 2).is_none(), "no apkscope: an unscoped add");
        assert!(apk_blocks(true, Ok(&[10123]), v).is_none());
        assert!(apk_blocks(false, Ok(&[10123]), v - 2).is_none(), "not under /data/app");
    }

    #[test]
    fn an_unsafe_engine_leaves_every_mount_over_an_app_apk() {
        use super::{leave_app_mounts, Declined, Disposition, Surveyed, APP_MOUNT_LEFT};
        let survey = || -> Vec<Surveyed> {
            [
                ("/data/app/~~a==/com.foo-b==/base.apk", Disposition::Absorb),
                ("/data/app/~~a==/com.foo-b==/split_x.apk", Disposition::Redundant),
                ("/data/app/~~a==/com.bar-b==/base.apk", Disposition::Declined(Declined::Listed("x"))),
                ("/system/app/X/X.apk", Disposition::Absorb),
            ]
            .into_iter()
            .map(|(t, disposition)| Surveyed {
                target: t.into(),
                source: "/data/adb/modules/m/x.apk".into(),
                disposition,
            })
            .collect()
        };
        let mut s = survey();
        leave_app_mounts(&mut s, || true);
        assert!(matches!(s[0].disposition, Disposition::Leaking(APP_MOUNT_LEFT)));
        assert!(matches!(s[1].disposition, Disposition::Leaking(APP_MOUNT_LEFT)));
        assert!(matches!(s[2].disposition, Disposition::Declined(_)), "the user's own choice");
        assert!(matches!(s[3].disposition, Disposition::Absorb), "not an installed app");
        let mut s = survey();
        leave_app_mounts(&mut s, || false);
        assert!(matches!(s[0].disposition, Disposition::Absorb));
        assert!(matches!(s[1].disposition, Disposition::Redundant));
        leave_app_mounts(&mut s[3..], || panic!("no app mount, nothing to ask the engine"));
        assert!(APP_MOUNT_LEFT.contains(crate::nm::caps::SAFE_APP_DELETE));
    }

    #[test]
    fn an_unreadable_apkscope_leaves_a_live_rule_alone() {
        use super::scope_decision;

        // Not an APK: no deny set is expected, so it can never read as stale.
        assert!(scope_decision(false, Some(&[10397]), &[]));
        assert!(scope_decision(false, None, &[]));

        // The case the fix exists for: apkscope changed under a live rule.
        assert!(scope_decision(true, Some(&[10397]), &[10397]), "unchanged -> nothing to do");
        assert!(!scope_decision(true, Some(&[10170, 10397]), &[10397]), "an app was added");
        assert!(!scope_decision(true, Some(&[10397]), &[]), "was unscoped, now excluded");
        assert!(!scope_decision(true, Some(&[]), &[10397]), "exclusion removed");

        // And the trap. Every caller answers a mismatch by deleting and re-adding, while
        // add_rule REFUSES an unresolvable apkscope rather than serve unscoped -- so
        // "false" here would delete a working rule and then fail to put it back. An
        // unreadable list must leave the rule serving.
        assert!(scope_decision(true, None, &[10397]), "unreadable must not mean stale");
        assert!(scope_decision(true, None, &[]));
    }
    use super::*;

    #[test]
    fn the_takeover_switch_reads_only_on_and_off() {
        for on in ["", "# note\n", "on\n", "\u{feff}on # default\n"] {
            assert_eq!(parse_auto(on), Some(true), "{on:?}");
        }
        assert_eq!(parse_auto("# mine\noff\n"), Some(false));
        for bad in ["of", "on\noff\n", "OFF"] {
            assert_eq!(parse_auto(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_mount_checks_see_every_partition_the_planner_guards() {
        for r in ROM_ROOTS {
            assert!(ROM_ROOTS_SEEN.contains(r), "{r}");
        }
        for p in crate::mount::BOOT_CRITICAL_PARTITIONS {
            let root = format!("/{p}/");
            assert!(ROM_ROOTS_SEEN.contains(&root.as_str()), "{root}");
        }
    }

    #[test]
    fn a_mount_the_module_system_did_not_make_is_never_ours_to_unmount() {
        // /data is the fs root for 254:6, so a row's `root` field resolves against it.
        let mi = concat!(
            "20 1 254:6 / /data rw - ext4 /dev/block/dm-9 rw\n",
            // a module's own bind -- ours
            "40 20 254:6 /adb/modules/mymod/system/etc/hosts /system/etc/hosts rw - ext4 /dev/block/dm-9 rw\n",
            // an ad-blocker binding from its own data dir -- NOT ours
            "41 20 254:6 /adb/../misc/adaway/hosts /system/etc/motd rw - ext4 /dev/block/dm-9 rw\n",
            // something outside /data/adb entirely -- NOT ours
            "42 20 254:6 /local/tmp/hosts /system/etc/issue rw - ext4 /dev/block/dm-9 rw\n",
        );
        let rows = parse_mountinfo_bytes(mi.as_bytes());

        assert_eq!(
            ownership_of(&rows, Path::new("/system/etc/hosts")),
            Some((true, 1)),
            "a bind whose source is a module tree is the module system's"
        );
        assert_eq!(
            ownership_of(&rows, Path::new("/system/etc/issue")),
            Some((false, 1)),
            "a source outside /data/adb must never be unmounted on our behalf"
        );
        // Nothing mounted here at all: "cannot tell" rather than "yes".
        assert_eq!(ownership_of(&rows, Path::new("/system/etc/nothing")), None);
    }

    #[test]
    fn a_stack_is_ours_only_if_every_row_in_it_is() {
        // Two mounts at one path: ours on the bottom, a foreign one stacked on top. The
        // old code popped exactly one, which would have destroyed the foreign mount.
        let mi = concat!(
            "20 1 254:6 / /data rw - ext4 /dev/block/dm-9 rw\n",
            "40 20 254:6 /adb/modules/mymod/system/etc/hosts /system/etc/hosts rw - ext4 /dev/block/dm-9 rw\n",
            "41 20 254:6 /local/tmp/hosts /system/etc/hosts rw - ext4 /dev/block/dm-9 rw\n",
        );
        let rows = parse_mountinfo_bytes(mi.as_bytes());
        assert_eq!(
            ownership_of(&rows, Path::new("/system/etc/hosts")),
            Some((false, 2)),
            "one foreign row in the stack makes the whole target untouchable"
        );
    }

    #[test]
    fn only_an_already_injected_mount_may_be_unmounted_in_another_namespace() {
        let plain = Path::new("/system/etc/f");
        let no_aliases: &[(PathBuf, PathBuf)] = &[];
        // Redundant means a live injection already serves that path, so dropping the mount
        // changes nothing an app can read.
        assert!(droppable_elsewhere(&Disposition::Redundant, plain, no_aliases, false));
        // Everything else is content the owning module is the only source of. Unmounting it
        // inside zygote's namespace would break the module where it cannot see why.
        assert!(!droppable_elsewhere(&Disposition::Absorb, plain, no_aliases, false));
        assert!(!droppable_elsewhere(&Disposition::Leaking("whatever the reason"), plain, no_aliases, false));
        assert!(!droppable_elsewhere(&Disposition::Declined(Declined::MustBind), plain, no_aliases, false));
        assert!(!droppable_elsewhere(&Disposition::Declined(Declined::Framework("zygisk_lsposed".to_string())), plain, no_aliases, false));
    }

    #[test]
    fn my_partitions_are_never_dropped_from_another_namespace_at_runtime() {
        let aliases = vec![(
            PathBuf::from("/mnt/vendor/my_product"),
            PathBuf::from("/my_product"),
        )];
        for target in [
            Path::new("/my_product/media/bootanimation"),
            Path::new("/mnt/vendor/my_product/media/bootanimation"),
        ] {
            // The in-namespace pass refuses these; zygote's namespace is inherited by every app,
            // so it must refuse them too rather than being the one place the exception is made.
            assert!(!runtime_droppable(target, &aliases));
            assert!(
                !droppable_elsewhere(&Disposition::Redundant, target, &aliases, false),
                "a my_* mount was droppable from another namespace at runtime: {}",
                target.display()
            );
            // The pre-zygote pass may still take them, exactly as in our own namespace.
            assert!(droppable_elsewhere(&Disposition::Redundant, target, &aliases, true));
        }
        // An ordinary ROM path is still droppable at runtime; the refusal is my_*-specific.
        assert!(droppable_elsewhere(
            &Disposition::Redundant,
            Path::new("/system/etc/f"),
            &aliases,
            false
        ));
    }

    #[test]
    fn a_bind_that_carries_no_file_anywhere_is_a_hide_not_an_injection() {
        let root = std::env::temp_dir().join(format!("nm-emptybind-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mk = |p: &Path| fs::create_dir_all(p).unwrap();

        mk(&root.join("bare"));
        mk(&root.join("nested/oat"));
        mk(&root.join("has-file"));
        fs::write(root.join("has-file/App.apk"), b"x").unwrap();
        mk(&root.join("file-deeper/oat/arm64"));
        fs::write(root.join("file-deeper/oat/arm64/App.odex"), b"x").unwrap();

        // The debloater case: an empty directory bound over a ROM app folder.
        assert!(tree_has_no_files(&root.join("bare"), TREE_SCAN_DEPTH));
        // Still a hide: empty subdirectories carry nothing to inject either.
        assert!(tree_has_no_files(&root.join("nested"), TREE_SCAN_DEPTH));
        // These have content, so they absorb into injections as before.
        assert!(!tree_has_no_files(&root.join("has-file"), TREE_SCAN_DEPTH));
        assert!(!tree_has_no_files(&root.join("file-deeper"), TREE_SCAN_DEPTH));
        // An unreadable or missing source is never treated as "empty on purpose".
        assert!(!tree_has_no_files(&root.join("does-not-exist"), TREE_SCAN_DEPTH));
        // Depth is capped, and hitting the cap must not claim the tree is empty.
        assert!(!tree_has_no_files(&root.join("nested"), 1));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_empty_dir_takeover_expires_when_its_mount_stops_coming_back() {
        // Same record as a tmpfs takeover: while the module still binds the directory the
        // hide lives, and the boot after the module goes away it is released.
        assert!(tmpfs_entry_lives(false, "boot-1", "boot-2", true), "module still binds it");
        assert!(tmpfs_entry_lives(false, "boot-2", "boot-2", false), "taken over this boot");
        assert!(!tmpfs_entry_lives(false, "boot-1", "boot-2", false), "module is gone");
    }

    #[test]
    fn the_package_is_taken_from_the_first_hyphen_not_the_last() {
        let pkg = |p: &str| pkg_of_apk_target(Path::new(p));
        for (dir, want) in [
            ("com.aurora.store-wGPab65m-g9eKk4hn6AwhQ==", "com.aurora.store"),
            ("com.google.android.apps.podcasts-aFR-fM5j_05Sjby4cePVSQ==",
             "com.google.android.apps.podcasts"),
            ("com.secondream.novagram-eId8imI-ZGqO1myGu9Qy8g==", "com.secondream.novagram"),
            ("com.foo-b==", "com.foo"),
        ] {
            assert_eq!(
                pkg(&format!("/data/app/~~a==/{dir}/base.apk")).as_deref(),
                Some(want),
                "{dir}"
            );
        }
        assert_eq!(pkg("/data/app/~~a==/nodots-b==/base.apk"), None);
        assert_eq!(pkg("/system/app/Foo/Foo.apk"), None);
    }

    #[test]
    fn a_split_apk_row_is_not_repointed_onto_the_base_apk() {
        let split = Path::new("/data/app/~~a==/com.foo-a==/split_config.arm64_v8a.apk");
        let base = Path::new("/data/app/~~b==/com.foo-b==/base.apk");
        assert!(is_app_apk(split), "a split target is recordable in the first place");
        assert_ne!(
            split.file_name(),
            base.file_name(),
            "the guard that stops the re-point is the file-name comparison"
        );
    }

    #[test]
    fn a_repointed_apk_moves_its_row_and_an_uninstall_drops_it() {
        let old = PathBuf::from("/data/app/~~a==/com.foo-a==/base.apk");
        let now = PathBuf::from("/data/app/~~b==/com.foo-b==/base.apk");
        let gone = PathBuf::from("/data/app/~~c==/com.bar-c==/base.apk");
        let keep = PathBuf::from("/data/app/~~d==/com.baz-d==/base.apk");
        let src = PathBuf::from("/data/adb/rvhc/patched.apk");

        let pairs = vec![
            (old.clone(), src.clone()),
            (gone.clone(), src.clone()),
            (keep.clone(), src.clone()),
        ];
        let (next, changed) =
            apply_apk_refresh(pairs, &[(old.clone(), now.clone())], std::slice::from_ref(&gone));

        assert!(changed);
        assert!(next.iter().any(|(t, s)| *t == now && *s == src), "row follows the app");
        assert!(!next.iter().any(|(t, _)| *t == old), "the dead path is gone");
        assert!(!next.iter().any(|(t, _)| *t == gone), "an uninstall retires its row");
        assert!(next.iter().any(|(t, _)| *t == keep), "an untouched row survives");
    }

    #[test]
    fn a_repoint_onto_an_already_recorded_target_does_not_duplicate_it() {
        let old = PathBuf::from("/data/app/~~a==/com.foo-a==/base.apk");
        let now = PathBuf::from("/data/app/~~b==/com.foo-b==/base.apk");
        let src = PathBuf::from("/data/adb/rvhc/patched.apk");
        let (next, changed) = apply_apk_refresh(
            vec![(old.clone(), src.clone()), (now.clone(), src.clone())],
            &[(old, now.clone())],
            &[],
        );
        assert!(changed);
        assert_eq!(next.iter().filter(|(t, _)| *t == now).count(), 1);
        assert_eq!(next.len(), 1);
    }

    #[test]
    fn prune_drops_rows_from_uninstalled_modules() {
        let pairs = vec![
            (
                PathBuf::from("/system/etc/hosts"),
                PathBuf::from("/data/adb/modules/nmt06_selfmount/hosts"),
            ),
            (
                PathBuf::from("/system/etc/other"),
                PathBuf::from("/data/adb/modules/still_here/other"),
            ),
        ];
        let (kept, gone) = prune_absorbed_pairs(pairs, |id| id == "still_here", |_| true);
        assert_eq!(gone, vec!["nmt06_selfmount".to_string()]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].0, PathBuf::from("/system/etc/other"));
    }

    #[test]
    fn prune_keeps_a_live_module_whose_payload_is_not_built_yet() {
        let pairs = vec![(
            PathBuf::from("/system/etc/hosts"),
            PathBuf::from("/data/adb/modules/runtime_built/system/etc/hosts"),
        )];
        let (kept, gone) = prune_absorbed_pairs(pairs, |_| true, |_| true);
        assert!(gone.is_empty());
        assert_eq!(kept.len(), 1);
    }

    #[test]
    fn prune_keeps_staged_and_unattributable_rows() {
        let pairs = vec![
            (
                PathBuf::from("/system/a"),
                PathBuf::from("/data/adb/modules_update/upd/system/a"),
            ),
            (PathBuf::from("/system/b"), PathBuf::from("/data/local/tmp/b")),
        ];
        let (kept, gone) = prune_absorbed_pairs(pairs, |id| id == "upd", |_| true);
        assert!(gone.is_empty(), "staged or unattributable rows must survive");
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn owning_module_reads_both_trees() {
        assert_eq!(
            owning_module(Path::new("/data/adb/modules/foo/system/etc/x")).as_deref(),
            Some("foo")
        );
        assert_eq!(
            owning_module(Path::new("/data/adb/modules_update/foo/x")).as_deref(),
            Some("foo")
        );
        assert_eq!(owning_module(Path::new("/data/local/tmp/x")), None);
        assert_eq!(owning_module(Path::new("/data/adb/modules/")), None);
    }

    #[test]
    fn a_refresh_that_moved_nothing_reports_no_change() {
        let p = vec![(PathBuf::from("/data/app/~~a==/com.foo-a==/base.apk"), PathBuf::from("/x"))];
        let (_, changed) = apply_apk_refresh(p, &[], &[]);
        assert!(!changed);
    }

    const SAMPLE: &str = "\
205 1 254:78 / /data rw,nosuid,nodev,noatime shared:2 - f2fs /dev/block/dm-78 rw
10222 205 254:78 /local/tmp/bt/src/f /data/local/tmp/bt/dst/f rw,noatime shared:60 - f2fs /dev/block/dm-78 rw
900 205 254:78 /adb/modules/foo/system/bin/x /system/bin/x rw,noatime shared:9 - f2fs /dev/block/dm-78 rw
35 1 0:35 / /product ro,noatime - erofs /dev/block/dm-25 ro";

    #[test]
    fn a_tmpfs_over_the_rom_is_recognised() {
        let line = "359 149 0:129 / /product/app/YouTube rw,relatime shared:77 - tmpfs none rw,seclabel";
        assert_eq!(rom_tmpfs_target(line).as_deref(), Some(Path::new("/product/app/YouTube")));
    }

    #[test]
    fn the_tmpfs_record_round_trips_stamped_and_unstamped_lines() {
        let v = parse_tmpfs_record(
            "# header\n\
             /product/app/YouTube\tb9f0-1\n\
             \n\
             /system/app/Old\n",
        );
        let row = |t: &str, b: &str, durable| TmpfsHide {
            target: PathBuf::from(t),
            seen_boot: b.to_string(),
            durable,
        };
        assert_eq!(
            v,
            vec![row("/product/app/YouTube", "b9f0-1", false), row("/system/app/Old", "", false)]
        );
        let rows = vec![row("/product/app/A", "boot-1", true), row("/product/app/B", "boot-1", false)];
        let back = parse_tmpfs_record(&absorbed_tmpfs_body(&rows));
        assert_eq!(back, rows, "the durable column round-trips, and is absent when false");
    }

    #[test]
    fn a_takeover_popped_at_boot_outlives_that_boots_absorb() {
        let mut e = TmpfsHide {
            target: PathBuf::from("/product/app/Foo"),
            seen_boot: "boot-1".into(),
            durable: false,
        };
        // Boot 2: the module re-made its tmpfs and the boot pass took it down.
        assert!(restamp_tmpfs_hide(&mut e, "boot-2"));
        assert!(tmpfs_entry_lives(false, &e.seen_boot, "boot-2", false), "kept at +10 s");
        assert!(!restamp_tmpfs_hide(&mut e, "boot-2"), "nothing to rewrite twice");
        // Boot 3: the module is gone, so nothing was taken down and nothing restamps it.
        assert!(!tmpfs_entry_lives(false, &e.seen_boot, "boot-3", false), "expires");
    }

    #[test]
    fn a_takeover_expires_only_after_a_boot_without_its_tmpfs() {
        assert!(tmpfs_entry_lives(true, "old-boot", "this-boot", false));
        assert!(tmpfs_entry_lives(false, "this-boot", "this-boot", false));
        assert!(tmpfs_entry_lives(false, "old-boot", "this-boot", true));
        assert!(tmpfs_entry_lives(false, "", "this-boot", false));
        assert!(!tmpfs_entry_lives(false, "old-boot", "this-boot", false));
    }

    #[test]
    fn a_tmpfs_over_a_partition_root_is_recognised_but_never_hidden() {
        let line = "360 149 0:130 / /my_product rw,relatime shared:78 - tmpfs none rw,seclabel";
        assert_eq!(rom_tmpfs_target(line).as_deref(), Some(Path::new("/my_product")));
        assert!(crate::whiteout::validate("/my_product").is_err());
        assert!(crate::whiteout::validate("/product/app/YouTube").is_ok());
    }

    #[test]
    fn stock_mounts_are_left_alone() {
        for line in [
            "20 1 0:20 / /dev rw - tmpfs tmpfs rw",
            "25 1 0:21 / /apex rw - tmpfs tmpfs rw",
            "30 1 0:22 / /mnt rw - tmpfs tmpfs rw",
            "40 1 8:6 / /vendor/firmware_mnt ro - vfat /dev/block/sde6 ro",
            "41 1 0:99 / /product/lib ro - overlay overlay-overlay ro",
        ] {
            assert!(rom_tmpfs_target(line).is_none(), "{line}");
        }
    }

    #[test]
    fn a_package_name_is_recoverable_from_its_apk_path() {
        assert_eq!(
            pkg_of_apk_target(Path::new(
                "/data/app/~~j9-uUJRSd2LZbuW==/com.google.android.youtube-ZvGL==/base.apk"
            ))
            .as_deref(),
            Some("com.google.android.youtube")
        );
        assert_eq!(
            pkg_of_apk_target(Path::new("/data/app/com.foo.bar-1/base.apk")).as_deref(),
            Some("com.foo.bar")
        );
    }

    #[test]
    fn a_package_name_is_not_guessed_from_anything_else() {
        for p in [
            "/data/app/~~a==/nodots-b==/base.apk",
            "/data/app/~~a==/com.foo/base.apk",
            "/product/overlay/x.apk",
            "/data/app/~~a==/com.foo-b==/lib/arm64/libx.so",
        ] {
            assert!(pkg_of_apk_target(Path::new(p)).is_none(), "{p}");
        }
    }

    #[test]
    fn an_app_apk_bind_is_absorbable() {
        let src = Path::new("/data/adb/rvhc/youtube-morphe-jhc-arm64.apk");
        let target = Path::new("/data/app/~~j9-uUJRSd2LZbuW==/com.google.android.youtube-ZvGL==/base.apk");
        assert!(is_app_apk(target));
        assert!(is_absorbable(src, target));
    }

    #[test]
    fn split_apks_and_the_legacy_layout_count_too() {
        assert!(is_app_apk(Path::new("/data/app/~~a==/com.foo-b==/split_config.arm64_v8a.apk")));
        assert!(is_app_apk(Path::new("/data/app/com.foo-1/base.apk")));
    }

    #[test]
    fn other_data_targets_stay_refused() {
        let src = Path::new("/data/adb/modules/x/foo");
        for t in [
            "/data/app/~~a==/com.foo-b==/lib/arm64/libx.so",
            "/data/app/~~a==/com.foo-b==/oat/arm64/base.odex",
            "/data/data/com.foo/files/x.apk",
            "/data/local/tmp/base.apk",
            "/data/app/base.apk",
        ] {
            assert!(!is_app_apk(Path::new(t)), "{t}");
            assert!(!is_absorbable(src, Path::new(t)), "{t}");
        }
    }

    #[test]
    fn resolves_a_bind_source_via_its_filesystem_root() {
        let rows = parse_mountinfo(SAMPLE);
        let roots = fs_roots(&rows);
        let m = rows.iter().find(|r| r.target == Path::new("/system/bin/x")).unwrap();
        assert_eq!(
            source_of(m, &roots).unwrap(),
            PathBuf::from("/data/adb/modules/foo/system/bin/x")
        );
    }

    #[test]
    fn only_module_backed_rom_targets_are_absorbable() {
        let rows = parse_mountinfo(SAMPLE);
        let roots = fs_roots(&rows);
        for r in &rows {
            let Some(src) = source_of(r, &roots) else { continue };
            let want = r.target == Path::new("/system/bin/x");
            assert_eq!(is_absorbable(&src, &r.target), want, "{:?}", r.target);
        }
    }

    #[test]
    fn whole_filesystem_mounts_are_never_absorbed() {
        let rows = parse_mountinfo(SAMPLE);
        let roots = fs_roots(&rows);
        let prod = rows.iter().find(|r| r.target == Path::new("/product")).unwrap();
        assert!(source_of(prod, &roots).is_none());
    }

    #[test]
    fn skip_list_matches_module_id_or_target_prefix() {
        let src = Path::new("/data/adb/modules/zygisk_lsposed/bin/dex2oat");
        let tgt = Path::new("/apex/com.android.art/bin/dex2oat64");
        assert!(is_skipped(src, tgt, &["zygisk_lsposed".into()]), "module id");
        assert!(is_skipped(src, tgt, &["/apex/".into()]), "target prefix");
        assert!(!is_skipped(src, tgt, &["other_module".into()]));
        assert!(!is_skipped(src, tgt, &["/system/".into()]));
        assert!(!is_skipped(src, tgt, &[]));
    }

    #[test]
    fn a_built_in_entry_is_not_blamed_on_the_users_file() {
        let skips: Vec<String> = vec![BUILTIN_SKIPS[0].into(), "/system/etc/hosts".into()];
        let from = |t: &str| {
            let src = Path::new("/data/adb/tool/file");
            match declined_reason_with(src, Path::new(t), &skips, SKIP_FILE, &HashSet::new()) {
                Some(Declined::Listed(from)) => from,
                _ => "",
            }
        };
        assert_eq!(from("/apex/com.android.art/bin/dex2oat64"), BUILTIN_LIST);
        assert_eq!(from("/system/etc/hosts"), SKIP_FILE);
        assert_eq!(from("/system/etc/other"), "");
    }

    #[test]
    fn path_key_covers_any_fork_id() {
        let tgt = Path::new("/apex/com.android.art/bin/dex2oat64");
        let key: Vec<String> = vec!["/apex/com.android.art/bin/dex2oat".into()];
        for id in ["zygisk_lsposed", "zygisk_lsposed_next", "lsposed", "some_new_fork"] {
            let src = PathBuf::from(format!("/data/adb/modules/{id}/bin/dex2oat"));
            assert!(is_skipped(&src, tgt, &key), "path key must cover fork id {id}");
        }
        let idkey: Vec<String> = vec!["zygisk_lsposed".into()];
        let other = PathBuf::from("/data/adb/modules/zygisk_lsposed_next/bin/dex2oat");
        assert!(!is_skipped(&other, tgt, &idkey), "id key cannot cover a renamed fork");
    }

    #[test]
    fn builtin_covers_every_dex2oat_path_vector_hooks() {
        let builtins: Vec<String> = BUILTIN_SKIPS.iter().map(|s| s.to_string()).collect();
        let src = PathBuf::from("/data/adb/modules/zygisk_vector/bin/dex2oat64");
        for p in [
            "/apex/com.android.runtime/bin/dex2oat",
            "/apex/com.android.runtime/bin/dex2oatd",
            "/apex/com.android.runtime/bin/dex2oat64",
            "/apex/com.android.runtime/bin/dex2oatd64",
            "/apex/com.android.art/bin/dex2oat32",
            "/apex/com.android.art/bin/dex2oatd32",
            "/apex/com.android.art/bin/dex2oat64",
            "/apex/com.android.art/bin/dex2oatd64",
        ] {
            assert!(is_skipped(&src, Path::new(p), &builtins), "must cover {p}");
        }
    }

    #[test]
    fn builtin_fallback_still_protects_hook_paths() {
        let builtins: Vec<String> = BUILTIN_SKIPS.iter().map(|s| s.to_string()).collect();
        let src = PathBuf::from("/data/adb/modules/anything/bin/dex2oat");
        assert!(is_skipped(&src, Path::new("/apex/com.android.art/bin/dex2oat64"), &builtins));
        assert!(is_skipped(&src, Path::new("/system/bin/app_process64"), &builtins));
        assert!(!is_skipped(&src, Path::new("/product/etc/foo.xml"), &builtins));
    }

    #[cfg(unix)]
    #[test]
    fn a_file_replaced_behind_its_rule_still_reads_as_stale_after_absorb() {
        use super::{inject, Nm, ScopeMap, Served};
        use crate::rulestate::{adopt, identity, is_stale};
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let (src, tgt, stub) = (d.path().join("src"), d.path().join("tgt"), d.path().join("nm"));
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&tgt).unwrap();
        // The engine takes the file, then a module update puts another one in its place.
        let body = "#!/bin/sh\nfor s; do :; done\nif [ -e \"$s.next\" ]; then mv \"$s.next\" \"$s\"; fi\n";
        std::fs::write(&stub, body).unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let nm = Nm::at(stub.to_string_lossy().into_owned());
        let file = |n: &str, body: &str| {
            std::fs::write(src.join(n), body).unwrap();
            identity(&src.join(n)).unwrap()
        };
        // Its rule is live and holds OLD; the same length hides the update from absorb.
        std::fs::write(tgt.join("kept"), "OLD").unwrap();
        let old = file("kept", "OLD");
        file("kept.new", "NEW");
        std::fs::rename(src.join("kept.new"), src.join("kept")).unwrap();
        file("added", "v1");
        let live = [(tgt.join("kept"), src.join("kept"))].into_iter().collect();
        let mut rec: std::collections::HashMap<_, _> =
            ["kept", "added", "raced"].map(|n| (tgt.join(n), old.clone())).into();

        let mut out = Served::default();
        assert_eq!(inject(&nm, &src, &tgt, &mut out, &live, &ScopeMap::new(), &mut 0), 0);
        assert_eq!(out.pairs.len(), 2);
        file("raced", "v1");
        let next = d.path().join("next");
        std::fs::write(&next, "v2").unwrap();
        std::fs::rename(&next, src.join("raced.next")).unwrap();
        let one = |n: &str| (src.join(n), tgt.join(n));
        let (s, t) = one("raced");
        assert_eq!(inject(&nm, &s, &t, &mut out, &live, &ScopeMap::new(), &mut 0), 0);
        assert_eq!(std::fs::read(&s).unwrap(), b"v2");

        adopt(&mut rec, &out.held);
        let stale = ["kept", "added", "raced"].map(|n| is_stale(&rec, &tgt.join(n), &src.join(n)));
        assert_eq!(stale, [true, false, true], "kept, added, raced");
    }

    #[test]
    fn a_target_mount_rs_would_not_inject_is_never_absorbed() {
        let none: Vec<String> = vec![];
        let modsrc = PathBuf::from("/data/adb/modules/SystemlessDebloater/dummy.apk");

        assert!(matches!(
            classify(&modsrc, Path::new("/my_product/app/Foo/Foo.apk"), &none, "test", &HashSet::new(), &Redundancy::default()).unwrap(),
            Disposition::Declined(Declined::MustBind)
        ));
        assert!(matches!(
            classify(&modsrc, Path::new("/apex/com.android.conscrypt/cacerts"), &none, "test", &HashSet::new(), &Redundancy::default()).unwrap(),
            Disposition::Leaking(_)
        ));
        assert!(matches!(
            classify(&modsrc, Path::new("/product"), &none, "test", &HashSet::new(), &Redundancy::default()).unwrap(),
            Disposition::Leaking(_)
        ));
        assert!(matches!(
            classify(&modsrc, Path::new("/system/app/Foo/Foo.apk"), &none, "test", &HashSet::new(), &Redundancy::default()).unwrap(),
            Disposition::Absorb
        ));
    }

    #[test]
    fn module_bind_over_an_installed_apk_is_absorbed() {
        let none: Vec<String> = Vec::new();
        let src = PathBuf::from("/data/adb/rvhc/youtube-morphe-jhc-arm64.apk");
        let tgt = PathBuf::from(
            "/data/app/~~j9-uUJRSd2LZbuWhGChmMg==/com.google.android.youtube-ZvGLpaBP8lRYo5dmzQ92LA==/base.apk",
        );
        let d = classify(&src, &tgt, &none, "test", &HashSet::new(), &Redundancy::default());
        assert!(
            matches!(d, Some(Disposition::Absorb)),
            "a module bind over an installed APK must be absorbed"
        );

        let scratch = PathBuf::from("/data/adb/modules/foo/tmp");
        assert!(
            classify(&src, &scratch, &none, "test", &HashSet::new(), &Redundancy::default())
                .is_none()
                || !matches!(
                    classify(&src, &scratch, &none, "test", &HashSet::new(), &Redundancy::default()),
                    Some(Disposition::Absorb)
                ),
            "module scratch space must never be absorbed"
        );
        let stock = PathBuf::from("/data/local/tmp/x");
        assert!(
            !matches!(
                classify(&stock, &tgt, &none, "test", &HashSet::new(), &Redundancy::default()),
                Some(Disposition::Absorb)
            ),
            "a non-module /data source must never be absorbed"
        );
    }

    #[test]
    fn a_bind_sourced_outside_data_adb_is_reported_not_ignored() {
        let d = classify(
            Path::new("/data/local/tmp/custom-ca-copy"),
            Path::new("/system/etc/security/cacerts"),
            &[],
            "test",
            &HashSet::new(),
            &Redundancy::default(),
        );
        assert!(matches!(d, Some(Disposition::Leaking(_))), "must be reported as a leak");

        for (s, t) in [
            ("/data/user", "/data_mirror/data_ce/null"),
            ("/data/media", "/mnt/pass_through/0/emulated"),
            ("/data/misc/profiles/cur", "/data_mirror/cur_profiles"),
        ] {
            assert!(
                classify(Path::new(s), Path::new(t), &[], "test", &HashSet::new(), &Redundancy::default()).is_none(),
                "stock plumbing {t} must not be reported"
            );
        }
    }

    const STOCK: &str = "\
58 57 254:23 / / ro,relatime shared:1 - erofs /dev/block/dm-23 ro
70 58 254:25 / /product ro,relatime shared:11 - erofs /dev/block/dm-25 ro
72 58 254:26 / /vendor ro,relatime shared:13 - erofs /dev/block/dm-26 ro
76 58 254:30 / /my_product ro,relatime shared:17 - erofs /dev/block/dm-30 ro
149 70 0:47 / /product/app ro,noatime shared:47 - overlay overlay-overlay ro
188 72 259:34 / /vendor/firmware_mnt ro,relatime shared:54 - vfat /dev/block/sde50 ro
64 58 0:22 / /mnt rw,nosuid shared:5 - tmpfs tmpfs rw
90 64 254:30 / /mnt/vendor/my_product ro,relatime shared:17 - erofs /dev/block/dm-30 ro
205 58 254:78 / /data rw,nosuid,nodev,noatime shared:2 - f2fs /dev/block/dm-78 rw
";

    fn table(extra: &str) -> Vec<MountRow> {
        parse_mountinfo(&format!("{STOCK}{extra}"))
    }

    fn source_at(rows: &[MountRow], target: &Path) -> PathBuf {
        let roots = fs_roots(rows);
        rows.iter()
            .filter(|r| r.target == target)
            .find_map(|r| source_of(r, &roots))
            .unwrap_or_default()
    }

    fn every_bind(rows: &[MountRow]) -> HashSet<(PathBuf, PathBuf)> {
        let roots = fs_roots(rows);
        rows.iter()
            .filter_map(|r| source_of(r, &roots).map(|s| (r.target.clone(), s)))
            .collect()
    }

    fn held_by(rows: &[MountRow], target: &str) -> Option<PathBuf> {
        let t = Path::new(target);
        match unmounts_needed(rows, t, &source_at(rows, t), t, &every_bind(rows)) {
            Err(Hold::Above(p)) | Err(Hold::Inside(p)) => Some(p),
            Err(Hold::Stacked(n)) => panic!("{target} is not stacked, got {n}"),
            Err(Hold::Covered(p)) => panic!("{target} is not covered, got {}", p.display()),
            Err(Hold::Unread) => panic!("a parsed table is never unread"),
            Ok(_) => None,
        }
    }

    #[test]
    fn the_mount_id_parent_and_fs_type_are_parsed() {
        let rows = table("");
        let app = rows.iter().find(|r| r.target == Path::new("/product/app")).unwrap();
        assert_eq!((app.id.as_str(), app.parent.as_str()), ("149", "70"));
        assert_eq!(app.fstype, "overlay");
        let mnt = rows.iter().find(|r| r.target == Path::new("/mnt")).unwrap();
        assert_eq!(mnt.fstype, "tmpfs", "optional fields before the separator do not shift it");
        let short = parse_mountinfo("1 1 0:1 / /x rw");
        assert_eq!(short[0].fstype, "", "a row with no separator has no fs type, not a panic");
    }

    #[test]
    fn stock_mounts_above_a_target_do_not_hold_it() {
        let rows = table(
            "900 149 254:78 /adb/modules/m/app/Foo.apk /product/app/Foo/Foo.apk rw - f2fs /dev/block/dm-78 rw
901 188 254:78 /adb/modules/m/mcfg_sw /vendor/firmware_mnt/image/mcfg_sw rw - f2fs /dev/block/dm-78 rw
",
        );
        assert_eq!(held_by(&rows, "/product/app/Foo/Foo.apk"), None, "overlayfs and erofs are the ROM");
        assert_eq!(held_by(&rows, "/vendor/firmware_mnt/image/mcfg_sw"), None, "a stock vfat is the ROM");
    }

    #[test]
    fn a_file_bind_under_a_live_directory_bind_is_held_and_so_is_the_directory() {
        let rows = table(
            "900 149 254:78 /adb/modules/m/tree/product/app/Dialer /product/app/Dialer rw - f2fs /dev/block/dm-78 rw
901 900 254:78 /adb/modules/m/override/Dialer.apk /product/app/Dialer/Dialer.apk rw - f2fs /dev/block/dm-78 rw
",
        );
        assert_eq!(
            held_by(&rows, "/product/app/Dialer/Dialer.apk"),
            Some(PathBuf::from("/product/app/Dialer")),
            "the rule would resolve through the directory bind onto the module's /data inode"
        );
        assert_eq!(
            held_by(&rows, "/product/app/Dialer"),
            Some(PathBuf::from("/product/app/Dialer/Dialer.apk")),
            "a lazy unmount of the directory would take the file bind down unserved"
        );
        assert_eq!(
            held_by(&rows, "/product/app/Dialers/x.apk"),
            None,
            "components, not string prefixes: Dialers is not under Dialer"
        );
    }

    #[test]
    fn the_hold_follows_the_live_table_not_a_list_made_before_the_pass() {
        let extra = "900 149 254:78 /adb/modules/a/system/app/Foo /product/app/Foo rw - f2fs /dev/block/dm-78 rw
901 900 254:78 /adb/modules/b/Foo.apk /product/app/Foo/Foo.apk rw - f2fs /dev/block/dm-78 rw
902 149 254:78 /adb/modules/c/Bar.apk /product/app/Bar/Bar.apk rw - f2fs /dev/block/dm-78 rw
";
        let mut rows = table(extra);
        let mut order: Vec<PathBuf> = rows
            .iter()
            .filter(|r| r.root.starts_with("/adb/modules/"))
            .map(|r| r.target.clone())
            .collect();
        order.sort_by_key(|t| std::cmp::Reverse(t.components().count()));
        let mut taken: Vec<PathBuf> = Vec::new();
        for t in &order {
            let src = source_at(&rows, t);
            if unmounts_needed(&rows, t, &src, t, &every_bind(&rows)).is_ok() {
                rows.retain(|r| r.target != *t);
                taken.push(t.clone());
            }
        }
        assert_eq!(
            taken,
            vec![PathBuf::from("/product/app/Bar/Bar.apk")],
            "the deeper bind is held by the live bind above it, and that bind by the one inside it"
        );
        assert!(rows.iter().any(|r| r.target == Path::new("/product/app/Foo")));
        assert!(rows.iter().any(|r| r.target == Path::new("/product/app/Foo/Foo.apk")));

        let mut rows = table(extra);
        rows.retain(|r| r.target != Path::new("/product/app/Foo"));
        assert_eq!(
            held_by(&rows, "/product/app/Foo/Foo.apk"),
            None,
            "once the directory bind is gone from the table, the file under it is free"
        );
    }

    #[test]
    fn a_tmpfs_an_image_or_a_rom_subtree_above_a_target_holds_it() {
        let rows = table(
            "950 70 0:130 / /product/media rw - tmpfs tmpfs rw
951 950 254:78 /adb/modules/m/boot.zip /product/media/boot.zip rw - f2fs /dev/block/dm-78 rw
960 70 7:12 / /product/priv-app/Img ro - ext4 /dev/block/loop12 ro
961 960 254:78 /adb/modules/m/a.apk /product/priv-app/Img/a.apk rw - f2fs /dev/block/dm-78 rw
970 58 254:26 /etc/foo /system/etc/foo ro - erofs /dev/block/dm-26 ro
971 970 254:78 /adb/modules/m/bar /system/etc/foo/bar rw - f2fs /dev/block/dm-78 rw
",
        );
        assert_eq!(held_by(&rows, "/product/media/boot.zip"), Some(PathBuf::from("/product/media")));
        assert_eq!(held_by(&rows, "/product/priv-app/Img/a.apk"), Some(PathBuf::from("/product/priv-app/Img")));
        assert_eq!(held_by(&rows, "/system/etc/foo/bar"), Some(PathBuf::from("/system/etc/foo")));
    }

    #[test]
    fn a_partition_bound_onto_its_own_path_is_not_foreign() {
        let rows = parse_mountinfo(
            "1 0 253:0 / /system_root ro - ext4 /dev/block/dm-0 ro
2 1 253:0 /system /system ro - ext4 /dev/block/dm-0 ro
3 1 254:78 / /data rw - f2fs /dev/block/dm-78 rw
4 2 254:78 /adb/modules/m/hosts /system/etc/hosts rw - f2fs /dev/block/dm-78 rw",
        );
        assert_eq!(held_by(&rows, "/system/etc/hosts"), None);
    }

    #[test]
    fn a_redundant_bind_is_judged_where_its_rule_is_served() {
        let rows = table(
            "910 90 254:78 /adb/modules/m/media/b /mnt/vendor/my_product/media/b rw - f2fs /dev/block/dm-78 rw
",
        );
        let target = Path::new("/mnt/vendor/my_product/media/b");
        let src = source_at(&rows, target);
        let binds = every_bind(&rows);
        assert!(
            matches!(
                unmounts_needed(&rows, target, &src, Path::new("/my_product/media/b"), &binds),
                Ok(1)
            ),
            "/mnt is a stock tmpfs, but the rule lands on the /my_product twin"
        );
        assert!(matches!(
            unmounts_needed(&rows, target, &src, target, &binds),
            Err(Hold::Above(_))
        ));
    }

    #[test]
    fn a_rom_tmpfs_under_a_live_bind_is_not_whiteouted_through_it() {
        let extra = "900 149 254:78 /adb/modules/m/app/Foo /product/app/Foo rw - f2fs /dev/block/dm-78 rw
951 900 0:131 / /product/app/Foo/oat rw - tmpfs tmpfs rw
952 149 0:132 / /product/app/Bar rw - tmpfs tmpfs rw
";
        let rows = table(extra);
        let targets: Vec<PathBuf> = extra.lines().filter_map(rom_tmpfs_target).collect();
        assert_eq!(targets.len(), 2);
        assert_eq!(
            foreign_ancestor(&rows, &targets[0]),
            Some(PathBuf::from("/product/app/Foo")),
            "the whiteout would land on the module's /data inode"
        );
        assert_eq!(
            foreign_ancestor(&rows, &targets[1]),
            None,
            "a tmpfs is not its own ancestor, and the stock overlay above it is the ROM"
        );
    }

    #[test]
    fn the_boot_pass_takes_over_a_bind_only_when_it_is_the_recorded_one() {
        let hosts = Path::new("/system/etc/hosts");
        let mine = Path::new("/data/adb/modules/adblock/system/etc/hosts");
        let row = |id: u32, parent: u32, m: &str| {
            format!("{id} {parent} 254:78 /adb/modules/{m}/system/etc/hosts /system/etc/hosts rw - f2fs /dev/block/dm-78 rw\n")
        };
        let pops = |extra: &str| recorded_bind_pops(&table(extra), hosts, mine);
        assert!(matches!(pops(&row(900, 58, "adblock")), Ok(1)));
        assert!(matches!(pops(&(row(900, 58, "adblock") + &row(901, 900, "adblock"))), Ok(2)));
        assert!(
            matches!(pops(&row(900, 58, "other")), Err(Hold::Stacked(1))),
            "another module's bind is not the recorded one"
        );
        assert!(matches!(
            pops(&(row(900, 58, "adblock") + &row(901, 900, "other"))),
            Err(Hold::Stacked(2))
        ));
        let dir_above = "900 58 254:78 /adb/modules/m/system/etc /system/etc rw - f2fs /dev/block/dm-78 rw\n";
        assert!(matches!(
            recorded_bind_pops(&table(dir_above), hosts, mine),
            Err(Hold::Above(_))
        ));
    }

    #[test]
    fn a_stack_is_unmounted_only_when_every_mount_in_it_is_absorbed_this_pass() {
        let hosts = Path::new("/system/etc/hosts");
        let mine = PathBuf::from("/data/adb/modules/x/hosts");
        let other = PathBuf::from("/data/adb/modules/y/system/etc/hosts");
        let declined = PathBuf::from("/data/adb/modules/zygisk_fw/hosts");
        let binds: HashSet<(PathBuf, PathBuf)> =
            [mine.clone(), other.clone()].into_iter().map(|s| (hosts.to_path_buf(), s)).collect();
        let count =
            |extra: &str, src: &Path| unmounts_needed(&table(extra), hosts, src, hosts, &binds);
        let row = |id: u32, parent: u32, src: &Path| {
            format!(
                "{id} {parent} 254:78 /{} /system/etc/hosts rw - f2fs /dev/block/dm-78 rw\n",
                src.strip_prefix("/data").unwrap().display()
            )
        };

        let alone = row(900, 58, &mine);
        assert!(matches!(count(&alone, &mine), Ok(1)));
        assert!(
            matches!(count(&row(900, 58, &declined), &mine), Err(Hold::Stacked(1))),
            "the one mount there is not a bind this pass absorbs"
        );

        let declined_on_top = row(900, 58, &mine) + &row(901, 900, &declined);
        assert!(
            matches!(count(&declined_on_top, &mine), Err(Hold::Stacked(2))),
            "the unmount would pop the declined mount on top"
        );
        let declined_below = row(900, 58, &declined) + &row(901, 900, &mine);
        assert!(
            matches!(count(&declined_below, &mine), Err(Hold::Stacked(2))),
            "popping the visible mount would uncover the declined one and nothing could be served"
        );

        let twice = row(900, 58, &mine) + &row(901, 900, &mine);
        assert!(
            matches!(count(&twice, &mine), Ok(2)),
            "the same bind made twice is popped twice, so the target really comes free"
        );

        let foreign = PathBuf::from("/data/local/tmp/hosts");
        let elsewhere = |extra: &str| elsewhere_pops(&table(extra), hosts, &binds);
        assert_eq!(elsewhere(""), Some(0));
        assert_eq!(elsewhere(&alone), Some(1));
        assert_eq!(elsewhere(&(row(900, 58, &mine) + &row(901, 900, &other))), Some(2));
        for (low, top) in [(&mine, &foreign), (&foreign, &mine), (&mine, &declined)] {
            let two = row(900, 58, low) + &row(901, 900, top);
            assert_eq!(elsewhere(&two), None, "{} under {}", low.display(), top.display());
        }

        let twin = Path::new("/mnt/vendor/odm/b");
        let on_twin = "899 90 0:77 / /mnt rw - tmpfs tmpfs rw\n\
            900 899 254:78 /adb/modules/m/b /mnt/vendor/odm/b rw - f2fs /dev/block/dm-78 rw\n";
        let m_b = HashSet::from([(twin.to_path_buf(), PathBuf::from("/data/adb/modules/m/b"))]);
        let on_twin = |extra: &str| elsewhere_pops(&table(&format!("{on_twin}{extra}")), twin, &m_b);
        let odm = "897 90 254:9 / /odm ro - erofs /dev/block/dm-9 ro\n\
            898 899 254:9 / /mnt/vendor/odm ro - erofs /dev/block/dm-9 ro\n";
        assert_eq!(on_twin(odm), Some(1), "the rule is on that table's /odm twin");
        assert_eq!(on_twin(""), None, "no twin there, and a tmpfs is above the rule");

        let two_modules = row(900, 58, &mine) + &row(901, 900, &other);
        assert!(
            matches!(count(&two_modules, &mine), Err(Hold::Covered(ref s)) if *s == other),
            "the lower bind is invisible and is taken with the one over it"
        );
        assert!(
            matches!(count(&two_modules, &other), Ok(2)),
            "the visible bind pops the whole stack and is the one served, as before"
        );
        let listed_upside_down = row(901, 900, &other) + &row(900, 58, &mine);
        assert!(
            matches!(count(&listed_upside_down, &other), Ok(2)),
            "the top is found by parent id, not by the order the table lists it"
        );

        let over_stock = table(
            "900 149 254:78 /adb/modules/x/product/app /product/app rw - f2fs /dev/block/dm-78 rw\n",
        );
        let app = Path::new("/product/app");
        let src = PathBuf::from("/data/adb/modules/x/product/app");
        assert!(
            matches!(
                unmounts_needed(&over_stock, app, &src, app, &every_bind(&over_stock)),
                Err(Hold::Stacked(2))
            ),
            "a bind over a stock mount would uncover the stock overlay, not the ROM directory"
        );

        assert!(matches!(count("", &mine), Ok(0)), "nothing mounted there means nothing to pop");
    }

    #[test]
    fn a_declined_framework_still_beats_the_target_rule() {
        let src = PathBuf::from("/data/adb/modules/anything/bin/dex2oat");
        let builtins: Vec<String> = BUILTIN_SKIPS.iter().map(|s| s.to_string()).collect();
        assert!(matches!(
            classify(&src, Path::new("/system/bin/app_process64"), &builtins, "built-in", &HashSet::new(), &Redundancy::default()).unwrap(),
            Disposition::Declined(Declined::Listed(_))
        ));
    }

    #[test]
    fn a_module_that_hooks_anywhere_has_all_its_mounts_declined() {
        const ROWS: &str = "\
205 1 254:78 / /data rw - f2fs /dev/block/dm-78 rw
900 205 254:78 /adb/modules/obfuscated_fw/bin/x /apex/com.android.art/bin/dex2oat64 rw - f2fs /dev/block/dm-78 rw
901 205 254:78 /adb/modules/obfuscated_fw/system/etc/f /system/etc/f rw - f2fs /dev/block/dm-78 rw
902 205 254:78 /adb/modules/plain_mod/system/etc/g /system/etc/g rw - f2fs /dev/block/dm-78 rw";
        let rows = parse_mountinfo(ROWS);
        let roots = fs_roots(&rows);
        let builtins: Vec<String> = BUILTIN_SKIPS.iter().map(|s| s.to_string()).collect();
        let hookers = hooking_modules(&rows, &roots, &builtins);
        assert!(hookers.contains("obfuscated_fw"), "must be identified by the path it hooks");
        assert!(!hookers.contains("plain_mod"), "an ordinary module must not be swept in");

        let d = classify(
            Path::new("/data/adb/modules/obfuscated_fw/system/etc/f"),
            Path::new("/system/etc/f"),
            &builtins,
            "test",
            &hookers,
            &Redundancy::default(),
        );
        assert!(matches!(d, Some(Disposition::Declined(Declined::HooksElsewhere(_)))));

        let d = classify(
            Path::new("/data/adb/modules/plain_mod/system/etc/g"),
            Path::new("/system/etc/g"),
            &builtins,
            "test",
            &hookers,
            &Redundancy::default(),
        );
        assert!(matches!(d, Some(Disposition::Absorb)));
    }

    #[test]
    fn mount_aliases_pair_mountpoints_sharing_dev_and_root() {
        let rows = parse_mountinfo(&[
            "1 0 254:34 / /mnt/vendor/my_product ro,noatime - f2fs /dev/block/dm-34 ro",
            "2 0 254:34 / /my_product ro,noatime - f2fs /dev/block/dm-34 ro",
            "3 0 254:78 / /data rw,noatime - f2fs /dev/block/dm-78 rw",
        ]
        .join("
"));
        let a = mount_aliases(&rows);
        assert!(a.contains(&(
            PathBuf::from("/mnt/vendor/my_product"),
            PathBuf::from("/my_product")
        )));
        assert!(a.contains(&(
            PathBuf::from("/my_product"),
            PathBuf::from("/mnt/vendor/my_product")
        )));
        assert!(!a.iter().any(|(x, _)| x == Path::new("/data")));
    }

    #[test]
    fn live_injections_ignores_per_uid_and_non_inject_rules() {
        let live = live_injections(
            "/system/etc/a -> /data/adb/modules/m/system/etc/a
             /system/etc/b -> /data/adb/modules/m/system/etc/b [UID: 10123]
             /system/etc/c (whiteout)
             /system/etc (virtual dir)",
        );
        assert_eq!(live.len(), 1);
        assert!(live.contains_key(Path::new("/system/etc/a")));
    }

    #[test]
    fn a_bind_over_already_injected_content_is_redundant_through_either_path() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("bootanimation");
        std::fs::create_dir_all(&src).unwrap();
        for f in ["bootanimation.zip", "rbootanimation.zip"] {
            std::fs::write(src.join(f), b"x").unwrap();
        }
        let list = format!(
            "/my_product/media/bootanimation/bootanimation.zip -> {0}/bootanimation.zip
             /my_product/media/bootanimation/rbootanimation.zip -> {0}/rbootanimation.zip",
            src.display()
        );
        let rows = parse_mountinfo(&[
            "1 0 254:34 / /mnt/vendor/my_product ro,noatime - f2fs /dev/block/dm-34 ro",
            "2 0 254:34 / /my_product ro,noatime - f2fs /dev/block/dm-34 ro",
        ]
        .join("
"));
        let red = Redundancy::new(&list, &rows);

        assert!(red.covers(&src, Path::new("/my_product/media/bootanimation")));
        assert!(red.covers(&src, Path::new("/mnt/vendor/my_product/media/bootanimation")));

        std::fs::write(src.join("extra.zip"), b"x").unwrap();
        assert!(!red.covers(&src, Path::new("/my_product/media/bootanimation")));
    }

    #[test]
    fn a_rule_from_another_source_does_not_make_a_bind_redundant() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("f");
        std::fs::write(&src, b"x").unwrap();
        let red = Redundancy::new("/system/etc/f -> /data/adb/modules/other/system/etc/f", &[]);
        assert!(!red.covers(&src, Path::new("/system/etc/f")));
        let red = Redundancy::new(&format!("/system/etc/f -> {}", src.display()), &[]);
        assert!(red.covers(&src, Path::new("/system/etc/f")));
    }

    #[test]
    fn a_file_another_module_ships_keeps_serving() {
        let d = tempfile::tempdir().unwrap();
        let ships = "/data/adb/modules/ads/system/etc/hosts";
        let at = Path::new("/system/etc/hosts");
        let own = Path::new("/data/adb/modules/own/hosts");
        let red = Redundancy::new(&format!("{} -> {ships}", at.display()), &[]);
        let yes = |s: &Path, t: &Path| {
            assert_eq!((s, t), (Path::new(ships), at));
            Some("ads".to_string())
        };
        let w = shadow_of(&red, own, at, yes).unwrap();
        assert_eq!((w.by.as_str(), w.own.as_str()), ("ads", "own"));
        assert_eq!((w.at.as_path(), w.serves.as_path()), (at, Path::new(ships)));
        let none = |src: &Path, why: &str| assert!(shadow_of(&red, src, at, yes).is_none(), "{why}");
        none(Path::new("/data/adb/modules/ads/new/hosts"), "the same module's second copy");
        none(Path::new("/data/adb/ads/hosts"), "no module owns the source");
        none(Path::new(ships), "the same source");
        none(d.path(), "a directory bind");
        assert!(shadow_of(&red, own, at, |_, _| None).is_none(), "its module no longer serves it");
        assert!(shadow_of(&Redundancy::new("", &[]), own, at, yes).is_none(), "no live rule");
        assert!(droppable_elsewhere(&Disposition::Shadowed(w), at, &[], false));
    }

    #[test]
    fn nothing_to_prove_is_not_redundant() {
        let d = tempfile::tempdir().unwrap();
        let empty = d.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let red = Redundancy::new("/system/etc/x -> /whatever", &[]);
        assert!(!red.covers(&empty, Path::new("/system/etc/x")));
        assert!(!red.covers(&d.path().join("missing"), Path::new("/system/etc/x")));
    }

    #[test]
    fn serving_is_judged_on_size_not_mtime() {
        let d = tempfile::tempdir().unwrap();
        let served = d.path().join("served");
        let source = d.path().join("source");
        std::fs::write(&served, b"1234").unwrap();
        std::fs::write(&source, b"1234").unwrap();
        let c = std::ffi::CString::new(source.to_str().unwrap()).unwrap();
        let times = libc::utimbuf { actime: 1_000_000, modtime: 1_000_000 };
        assert_eq!(unsafe { libc::utime(c.as_ptr(), &times) }, 0);
        assert!(already_serving(&served, &source));
        std::fs::write(&served, b"12345").unwrap();
        assert!(!already_serving(&served, &source));
        assert!(!already_serving(&d.path().join("gone"), &source));
    }

    #[test]
    fn my_partitions_are_never_dropped_at_runtime() {
        let aliases = vec![(
            PathBuf::from("/mnt/vendor/my_product"),
            PathBuf::from("/my_product"),
        )];
        assert!(!runtime_droppable(Path::new("/my_product/media/bootanimation"), &aliases));
        assert!(!runtime_droppable(
            Path::new("/mnt/vendor/my_product/media/bootanimation"),
            &aliases
        ));
        assert!(runtime_droppable(Path::new("/system/etc/f"), &aliases));
        assert!(runtime_droppable(Path::new("/product/media/x.zip"), &[]));
        assert!(runtime_droppable(Path::new("/system/etc/permissions/my_feature.xml"), &[]));
        assert!(runtime_droppable(Path::new("/product/overlay/my_rro.apk"), &[]));
        assert!(runtime_droppable(Path::new("/mnt/my_x/f"), &[]));
        assert!(!runtime_droppable(Path::new("/mnt/vendor/my_stock/app/X.apk"), &[]));
    }

    #[test]
    fn a_recorded_my_rule_is_re_served_only_before_zygote() {
        let my = Path::new("/my_bigball/app/Foo/Foo.apk");
        assert!(!reassertable_now(my, false), "the runtime absorb must not re-assert a my_* rule");
        assert!(reassertable_now(my, true), "the pre-zygote passes still re-serve it");
        assert!(reassertable_now(Path::new("/product/app/Foo/Foo.apk"), false));
        assert!(reassertable_now(
            Path::new("/data/app/~~a==/com.foo-b==/base.apk"),
            false
        ));
    }

    #[test]
    fn the_servable_twin_is_where_rules_land() {
        let aliases = vec![
            (PathBuf::from("/mnt/vendor/product"), PathBuf::from("/product")),
            (PathBuf::from("/product"), PathBuf::from("/mnt/vendor/product")),
        ];
        assert_eq!(
            servable(Path::new("/mnt/vendor/product/media/b"), &aliases),
            PathBuf::from("/product/media/b")
        );
        assert_eq!(
            servable(Path::new("/system/etc/f"), &aliases),
            PathBuf::from("/system/etc/f")
        );
        assert_eq!(
            servable(Path::new("/mnt/vendor/other/f"), &aliases),
            PathBuf::from("/mnt/vendor/other/f")
        );
    }

    #[test]
    fn user_skip_entries_add_to_the_builtins() {
        let (list, _, _) = skip_list();
        for b in BUILTIN_SKIPS {
            assert!(list.iter().any(|e| e == b), "built-in {b} must always be present");
        }
    }

    #[test]
    fn unescapes_octal_in_paths() {
        let rows = parse_mountinfo("1 1 0:1 /a\\040b /c\\040d rw - t s rw");
        assert_eq!(rows[0].root, "/a b");
        assert_eq!(rows[0].target, PathBuf::from("/c d"));
    }

    #[test]
    fn unescape_preserves_non_ascii() {
        let rows = parse_mountinfo("1 1 0:1 /caf\u{e9}\\040mod /data/caf\u{e9}\\040mod rw - t s rw");
        assert_eq!(rows[0].root, "/café mod");
        assert_eq!(rows[0].target, PathBuf::from("/data/café mod"));

        let rows = parse_mountinfo("1 1 0:1 /a\u{1F600}b\\040c /x\u{1F600}y\\040z rw - t s rw");
        assert_eq!(rows[0].root, "/a\u{1F600}b c");
        assert_eq!(rows[0].target, PathBuf::from("/x\u{1F600}y z"));

        let rows = parse_mountinfo("1 1 0:1 /a\\011b /c\\012d rw - t s rw");
        assert_eq!(rows[0].root, "/a\tb");
        assert_eq!(rows[0].target, PathBuf::from("/c\nd"));
    }

    #[test]
    fn one_undecodable_path_costs_one_row_not_the_table() {
        use std::os::unix::ffi::OsStrExt;
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"1 1 0:1 /before /data/before rw - t s rw\n");
        body.extend_from_slice(b"2 1 0:1 /caf\xe9 /data/caf\xe9 rw - t s rw\n");
        body.extend_from_slice(b"3 1 0:1 /after /data/after rw - t s rw\n");

        let rows = parse_mountinfo_bytes(&body);
        assert_eq!(rows.len(), 3, "the undecodable row must not take its neighbours");

        assert_eq!(rows[0].target, PathBuf::from("/data/before"));
        assert_eq!(rows[2].target, PathBuf::from("/data/after"));
        assert_eq!(
            rows[1].target.as_os_str().as_bytes(),
            b"/data/caf\xe9",
            "the non-UTF-8 target must survive byte for byte"
        );
    }

    #[test]
    fn re_absorbing_a_target_records_the_new_source() {
        let t = PathBuf::from("/product/app/A/A.apk");
        let old_src = PathBuf::from("/data/app/~~aaa==/pkg-1/base.apk");
        let new_src = PathBuf::from("/data/app/~~bbb==/pkg-2/base.apk");

        let mut all = vec![(t.clone(), old_src.clone())];
        merge_absorbed(&mut all, vec![(t.clone(), new_src.clone())]);

        assert_eq!(all.len(), 1, "the target must not be recorded twice");
        assert_eq!(
            all[0].1, new_src,
            "the record must name the source this pass served, not the first one ever absorbed"
        );

        let other = PathBuf::from("/product/app/B/B.apk");
        let other_src = PathBuf::from("/data/adb/modules/m/product/app/B/B.apk");
        merge_absorbed(&mut all, vec![(other.clone(), other_src.clone())]);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].1, new_src);
        assert_eq!(all[1], (other, other_src));
    }

    #[test]
    fn a_row_whose_source_vanished_is_dropped_even_with_no_owning_module() {
        let rvhc = (
            PathBuf::from("/data/app/~~x==/com.example-y==/base.apk"),
            PathBuf::from("/data/adb/rvhc/example-jhc.apk"),
        );
        let owned = (
            PathBuf::from("/product/app/A/A.apk"),
            PathBuf::from("/data/adb/modules/still_here/product/app/A/A.apk"),
        );

        let (kept, gone) = prune_absorbed_pairs(
            vec![rvhc.clone(), owned.clone()],
            |id| id == "still_here",
            |p| !p.starts_with("/data/adb/rvhc"),
        );
        assert_eq!(kept, vec![owned.clone()], "the unattributable dead row must go");
        assert_eq!(gone.len(), 1);
        assert!(gone[0].contains("rvhc"), "{gone:?}");

        let (kept, gone) = prune_absorbed_pairs(vec![rvhc.clone()], |_| true, |_| true);
        assert_eq!(kept, vec![rvhc], "a live source is not ours to drop");
        assert!(gone.is_empty());
    }

    #[test]
    fn an_octal_escaped_newline_cannot_forge_a_record_row() {
        let victim = "/data/app/~~aa==/com.victim-bb==/base.apk";
        let payload = "/data/adb/persist/pay.apk";
        let rows = parse_mountinfo(&format!(
            "1 1 0:1 / /system/etc/x\\012{victim}\\011{payload} rw - t s rw"
        ));
        let target = rows[0].target.clone();
        assert!(
            target.to_string_lossy().contains('\n'),
            "the escape must decode back to a real newline: {target:?}"
        );
        assert!(
            crate::mount::path_is_representable(&target).is_err(),
            "the shared gate must reject the decoded path"
        );

        let ok_t = PathBuf::from("/system/etc/ok");
        let ok_s = PathBuf::from("/data/adb/modules/ok/system/etc/ok");
        let body = absorbed_pairs_body(&[
            (target.clone(), PathBuf::from("/data/adb/modules/evil/x")),
            (ok_t.clone(), ok_s.clone()),
        ]);
        assert!(!body.contains(victim), "the forged line must not reach the record");
        let back = parse_absorbed_pairs(&body);
        assert_eq!(back, vec![(ok_t, ok_s)], "only the representable row may be written");

        let ok = PathBuf::from("/product/app/Ok");
        let row = |t: PathBuf| TmpfsHide { target: t, seen_boot: "boot-1".into(), durable: false };
        let body = absorbed_tmpfs_body(&[row(target), row(ok.clone())]);
        assert!(!body.contains(victim));
        let back = parse_tmpfs_record(&body);
        assert_eq!(back, vec![row(ok)]);
    }

    #[test]
    fn an_absorbed_apk_is_served_although_data_is_not_a_partition() {
        let apk = Path::new("/data/app/~~x==/com.google.android.youtube-y==/base.apk");
        assert_ne!(crate::mount::serve_mode(apk), crate::mount::Serve::Inject);
        assert_eq!(reserve_mode(apk), crate::mount::Serve::Inject);
        assert_eq!(
            reserve_mode(Path::new("/data/local/tmp/x")),
            crate::mount::serve_mode(Path::new("/data/local/tmp/x"))
        );
        assert_eq!(reserve_mode(Path::new("/system/etc/hosts")), crate::mount::Serve::Inject);
    }

    #[test]
    fn a_bind_unseen_for_two_late_passes_expires_and_a_boot_counts_once() {
        let t = PathBuf::from("/system/etc/foo");
        let record = vec![(t.clone(), PathBuf::from("/data/adb/modules/X/system/etc/foo"))];
        let mut seen: HashMap<PathBuf, Seen> = HashMap::new();
        assert!(judge_seen(&record, &mut seen, "b1").is_empty(), "first judgement only stamps");
        assert_eq!(seen[&t].boot, "b1");
        assert!(judge_seen(&record, &mut seen, "b2").is_empty());
        assert!(judge_seen(&record, &mut seen, "b2").is_empty(), "a boot counts once");
        assert_eq!(seen[&t].misses, 1);
        assert_eq!(judge_seen(&record, &mut seen, "b3"), vec![t.clone()]);
    }

    #[test]
    fn a_sighting_resets_the_count_and_rows_off_the_record_are_forgotten() {
        let t = PathBuf::from("/system/etc/foo");
        let record = vec![(t.clone(), PathBuf::from("/data/adb/x/foo"))];
        let mut seen: HashMap<PathBuf, Seen> = HashMap::from([
            (t.clone(), Seen { boot: "b3".into(), misses: 1, counted: "b2".into(), deny: Some(vec![7]) }),
            (PathBuf::from("/system/gone"), Seen::default()),
        ]);
        assert!(judge_seen(&record, &mut seen, "b3").is_empty());
        assert_eq!(seen[&t].misses, 0);
        assert_eq!(seen[&t].deny, Some(vec![7]), "a sighting keeps the recorded scope");
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn an_expired_row_releases_only_the_rule_absorb_put_there() {
        let live = crate::nm::parse_list(
            "/system/etc/a -> /data/adb/modules/X/a\n\
             /system/etc/b -> /data/adb/modules/Y/b\n\
             /system/etc/c (whiteout) [UID: 10123]\n",
        );
        let plan = |t: &str, s: &str| release_plan(&live, Path::new(t), Path::new(s), |_| true);
        assert!(matches!(plan("/system/etc/a", "/data/adb/modules/X/a"), Release::Ours(r) if r.len() == 1));
        assert!(
            matches!(plan("/system/etc/b", "/data/adb/modules/X/b"), Release::Foreign),
            "another module serves it now"
        );
        assert!(
            matches!(plan("/system/etc/c", "/data/adb/modules/X/c"), Release::Foreign),
            "a whiteout is never the rule absorb put there"
        );
        assert!(matches!(plan("/system/etc/d", "/data/adb/modules/X/d"), Release::Nothing));
    }

    #[test]
    fn an_expired_my_partition_row_is_held_for_the_boot_pass() {
        let row = |misses| Seen { boot: "b1".into(), misses, counted: "b3".into(), deny: None };
        let seen = HashMap::from([
            (PathBuf::from("/my_product/etc/f"), row(2)),
            (PathBuf::from("/my_product/etc/g"), row(1)),
            (PathBuf::from("/system/etc/f"), row(2)),
        ]);
        assert!(held_expired(Path::new("/my_product/etc/f"), &seen));
        assert!(!held_expired(Path::new("/my_product/etc/g"), &seen), "one miss short");
        assert!(!held_expired(Path::new("/system/etc/f"), &seen), "the late pass releases it");
        assert!(!held_expired(Path::new("/my_product/etc/new"), &seen));
    }

    #[test]
    fn the_seen_record_round_trips() {
        for deny in [None, Some(vec![]), Some(vec![1000, 10123])] {
            let seen: HashMap<PathBuf, Seen> = HashMap::from([(
                PathBuf::from("/data/app/~~a==/p-b==/base.apk"),
                Seen { boot: "1f-2e".into(), misses: 1, counted: "3d".into(), deny },
            )]);
            assert_eq!(parse_seen(&seen_body(&seen)), seen);
        }
        assert_eq!(parse_seen("/system/x\n")[Path::new("/system/x")], Seen::default());
    }

    #[test]
    fn a_rule_scoped_by_another_writer_is_not_absorbs() {
        let ours = scope_is_ours;
        assert!(!ours(&[1000], None, Some(&[])), "Morphe's scope, row from an older Suite");
        assert!(!ours(&[1000], Some(&[]), Some(&[])), "Morphe's scope");
        assert!(ours(&[], None, Some(&[10123])), "unscoped before an apkscope edit");
        assert!(ours(&[10123], Some(&[10123]), Some(&[10456])), "apkscope edited since");
        assert!(ours(&[10456], Some(&[10123]), Some(&[10456])));
        assert!(ours(&[1000], None, None), "apkscope unreadable: leave it alone");
    }

    #[test]
    fn a_payload_named_after_its_module_belongs_to_it() {
        let has = |i: &str| i == "yt-rvb";
        let m = |p: &str| serving_module(Path::new(p), has);
        assert_eq!(m("/data/adb/rvhc/yt-rvb.apk").as_deref(), Some("yt-rvb"));
        assert_eq!(m("/data/adb/rvhc/other.apk"), None);
        assert_eq!(m("/data/local/tmp/yt-rvb.apk"), None);
        assert_eq!(m("/data/adb/modules/a/yt-rvb.apk").as_deref(), Some("a"));
        let skips = vec!["yt-rvb".to_string()];
        let t = Path::new("/data/app/~~a==/p-b==/base.apk");
        assert!(is_skipped(Path::new("/data/adb/rvhc/yt-rvb.apk"), t, &skips));
        assert!(!is_skipped(Path::new("/data/adb/rvhc/other.apk"), t, &skips));
    }

    #[test]
    fn a_recorded_row_is_sighted_by_its_file_bind_or_its_directory_bind() {
        let surveyed = |t: &str, s: &str| Surveyed {
            target: t.into(),
            source: s.into(),
            disposition: Disposition::Absorb,
        };
        let record = vec![
            (PathBuf::from("/system/etc/a"), PathBuf::from("/data/adb/modules/X/system/etc/a")),
            (PathBuf::from("/system/fonts/b.ttf"), PathBuf::from("/data/adb/modules/Y/fonts/b.ttf")),
            (PathBuf::from("/system/etc/c"), PathBuf::from("/data/adb/modules/X/system/etc/c")),
        ];
        let binds = [
            surveyed("/system/etc/a", "/data/adb/modules/X/system/etc/a"),
            surveyed("/system/fonts", "/data/adb/modules/Y/fonts"),
            surveyed("/system/etc/c", "/data/adb/modules/Z/c"),
        ];
        assert_eq!(
            sighted(&record, &binds),
            vec![PathBuf::from("/system/etc/a"), PathBuf::from("/system/fonts/b.ttf")]
        );
    }

    #[test]
    fn a_bind_absorb_would_refuse_outright_is_left_mounted() {
        let d = tempfile::tempdir().unwrap();
        let fifo = d.path().join("marker");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let tgt = Path::new("/system/etc/marker");
        assert!(serves_nothing(&fifo, tgt).is_some(), "a FIFO file bind serves nothing");
        assert!(serves_nothing(d.path(), Path::new("/system/etc")).is_some(), "only a FIFO in it");
        fs::write(d.path().join("hosts"), b"x").unwrap();
        assert_eq!(serves_nothing(d.path(), Path::new("/system/etc")), None, "one file is served");
        assert_eq!(serves_nothing(&d.path().join("hosts"), Path::new("/system/etc/hosts")), None);
        assert!(serves_nothing(&d.path().join("hosts"), Path::new("/system/etc/a b ")).is_some());
    }

    #[test]
    fn the_report_checks_see_the_dlkm_partitions_and_mi_ext_and_absorb_does_not() {
        for p in ["/vendor_dlkm/lib/modules", "/system_dlkm/lib", "/odm_dlkm/x", "/mi_ext/product/app/X"] {
            assert!(on_rom_path_seen(p), "{p}");
            assert!(!on_rom_path(p), "absorb takes no mount over {p} yet");
        }
        assert!(on_rom_path_seen("/system/app/X") && !on_rom_path_seen("/data/local/tmp"));
    }
}
