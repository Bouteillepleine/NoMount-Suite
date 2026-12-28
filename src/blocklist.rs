
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

pub const BLOCKLIST_PATH: &str = "/data/adb/nomount/uidhide";

const LEGACY_PATH: &str = "/data/adb/nomount/blocklist";

const CACHE_PATH: &str = "/data/adb/nomount/uidhide.cache";

const CONF_PATH: &str = "/data/adb/nomount/uidhide.conf";

pub(crate) const PACKAGES_LIST: &str = "/data/system/packages.list";

const MODULES_DIR: &str = "/data/adb/modules";

pub const PER_USER_RANGE: u32 = 100_000;

pub const FIRST_APP_APPID: u32 = 10_000;

pub const APKSCOPE_PATH: &str = "/data/adb/nomount/apkscope";

/// Apps that must not see an absorbed APK injection: one package, glob or appid per
/// line, `#` comments, same shape as the uidconceal list. Absent or empty means OFF,
/// which is the shipped behaviour.
///
/// This is opt in on purpose. Scoping an APK rule costs it the RCU fast path, and it
/// changes what Play Protect reads for an app the operator never mentioned, so it is
/// not something a module update should start doing by itself.
///
/// An unreadable or unresolvable list is an Err, never an empty Vec: falling back to
/// "no exclusions" would serve the patched APK to the very app the operator was
/// hiding it from, silently, which is the one outcome worse than not serving it.
pub fn apk_scope() -> Result<Vec<u32>> {
    let raw = match std::fs::read_to_string(APKSCOPE_PATH) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).context("read apkscope"),
    };
    apk_scope_from(&raw, &installed_packages().unwrap_or_default())
        .with_context(|| APKSCOPE_PATH.to_string())
}

/// The testable half: file contents and `installed` injected.
///
/// A name that matches no installed package is skipped, not fatal: an app that is not
/// installed has nothing to hide from, and failing the whole list stopped every absorbed
/// APK from being served once one listed app was uninstalled. An unreadable package list
/// is still an Err, because then no name can be told apart from an uninstalled one.
pub fn apk_scope_from(raw: &str, installed: &[(String, u32)]) -> Result<Vec<u32>> {
    let entries: Vec<&str> = crate::statefile::list_entries(raw);
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    if installed.is_empty() {
        anyhow::bail!("the installed-package list could not be read, so no entry can be resolved");
    }
    let mut keep: Vec<&str> = Vec::new();
    let mut unmatched: Vec<&str> = Vec::new();
    for e in entries {
        if e.parse::<u32>().is_err() && expand(e, installed)?.is_empty() {
            unmatched.push(e);
            continue;
        }
        keep.push(e);
    }
    if let Some(note) = unmatched_note(&unmatched, redact_hide_list()) {
        eprintln!("{note}");
    }
    if keep.is_empty() {
        return Ok(Vec::new());
    }
    resolve_appid_list_in(&keep.join(","), installed)
}

/// apkscope names the apps patched APKs are kept from, so a redacted run (a shared export)
/// says how many entries were skipped, not which.
fn unmatched_note(unmatched: &[&str], redact: bool) -> Option<String> {
    match unmatched {
        [] => None,
        [_] if redact => Some(
            "nomount: apkscope: 1 entry matches no installed package - ignored until one does"
                .to_string(),
        ),
        _ if redact => Some(format!(
            "nomount: apkscope: {} entries match no installed package - ignored until one does",
            unmatched.len()
        )),
        _ => Some(format!(
            "nomount: apkscope: {} match{} no installed package - ignored until one does",
            unmatched.join(", "),
            if unmatched.len() == 1 { "es" } else { "" }
        )),
    }
}

/// The engine holds at most this many excluded appids per rule.
pub const DENY_MAX: usize = 8;

/// Comma-separated appids, package names or globs -> sorted, unique appids.
///
/// Names go through the same `expand` the hide list uses, so `com.google.android.gms`,
/// `*.gms` and a bare appid all behave here exactly as they do in `nomount uid`. A raw
/// uid is refused rather than normalised: someone passing 1010397 means "that app under
/// user 10", and silently widening it to every user is the kind of guess that hides a
/// mistake instead of surfacing it.
pub fn resolve_appid_list(spec: &str) -> Result<Vec<u32>> {
    let installed = installed_packages();
    if installed.is_none() {
        let named = spec
            .split(',')
            .map(str::trim)
            .find(|e| !e.is_empty() && e.parse::<u32>().is_err());
        if let Some(e) = named {
            anyhow::bail!(
                "packages.list could not be read, so {e} cannot be resolved - pass its appid instead"
            );
        }
    }
    resolve_appid_list_in(spec, &installed.unwrap_or_default())
}

/// The testable half: `installed` injected rather than shelled out of `pm`.
pub fn resolve_appid_list_in(spec: &str, installed: &[(String, u32)]) -> Result<Vec<u32>> {
    let mut out: Vec<u32> = Vec::new();

    for raw in spec.split(',') {
        let e = raw.trim();
        if e.is_empty() {
            anyhow::bail!("empty entry in the excluded-app list");
        }
        if let Ok(n) = e.parse::<u32>() {
            if n >= PER_USER_RANGE {
                anyhow::bail!(
                    "{e} is a raw uid, not an appid. Pass {} or the package name - one \
                     appid already covers that app under every user.",
                    appid(n)
                );
            }
            out.push(appid(n));
            continue;
        }
        let hits = expand(e, installed)?;
        if hits.is_empty() {
            anyhow::bail!("{e} matches no installed package");
        }
        for (_, uid) in hits {
            out.push(appid(uid));
        }
    }

    out.sort_unstable();
    out.dedup();
    if out.len() > DENY_MAX {
        anyhow::bail!(
            "{} apps named; the engine holds at most {DENY_MAX} per rule",
            out.len()
        );
    }
    Ok(out)
}

/// An SDK-sandbox uid (appid 20000-29999) counts as its app, as nm_appid_of maps it: stored
/// as typed, `uid block 20397` hid app 10397 while every later comparison missed it.
pub fn appid(uid: u32) -> u32 {
    let a = uid % PER_USER_RANGE;
    if (SDK_SANDBOX_START..=SDK_SANDBOX_END).contains(&a) {
        a - (SDK_SANDBOX_START - FIRST_APP_APPID)
    } else {
        a
    }
}

const SDK_SANDBOX_START: u32 = 20_000;
const SDK_SANDBOX_END: u32 = 29_999;

pub fn redact_hide_list() -> bool {
    std::env::var_os("NM_REDACT_HIDE_LIST").is_some()
}

pub enum Resolved {
    Uid(u32),
    NotInstalled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pattern {
    Prefix(String),
    Suffix(String),
    Contains(String),
}

pub const MIN_PATTERN_LITERAL: usize = 4;

impl Pattern {
    pub fn parse(entry: &str) -> Option<Result<Pattern>> {
        let e = entry.trim();
        if !e.contains('*') {
            return None;
        }
        let stripped = e.trim_start_matches('*').trim_end_matches('*');
        if stripped.contains('*') {
            return Some(Err(anyhow::anyhow!(
                "`*` is only allowed at the start and/or end"
            )));
        }
        if stripped.len() < MIN_PATTERN_LITERAL {
            return Some(Err(anyhow::anyhow!(
                "needs at least {MIN_PATTERN_LITERAL} literal characters \
                 (a broader glob would hide injections from most of the device)"
            )));
        }
        let lit = stripped.to_string();
        Some(Ok(match (e.starts_with('*'), e.ends_with('*')) {
            (true, true) => Pattern::Contains(lit),
            (true, false) => Pattern::Suffix(lit),
            (false, true) => Pattern::Prefix(lit),
            (false, false) => unreachable!("glob with no anchor"),
        }))
    }

    pub fn matches(&self, pkg: &str) -> bool {
        match self {
            Pattern::Prefix(p) => pkg.starts_with(p.as_str()),
            Pattern::Suffix(p) => pkg.ends_with(p.as_str()),
            Pattern::Contains(p) => pkg.contains(p.as_str()),
        }
    }
}

pub fn installed_packages() -> Option<Vec<(String, u32)>> {
    installed_from(&fs::read_to_string(PACKAGES_LIST).ok()?)
}

pub(crate) fn installed_from(list: &str) -> Option<Vec<(String, u32)>> {
    let parsed = parse_installed(list);
    if parsed.is_empty() { None } else { Some(parsed) }
}

fn parse_installed(list: &str) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    for line in list.lines() {
        let mut cols = line.split(' ');
        let (Some(pkg), Some(uid)) = (cols.next(), cols.next()) else { continue };
        if pkg.is_empty() {
            continue;
        }
        if let Ok(u) = uid.parse::<u32>() {
            out.push((pkg.to_string(), appid(u)));
        }
    }
    out
}

pub fn resolve_in(target: &str, installed: &[(String, u32)]) -> Result<Resolved> {
    let t = target.trim();
    if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
        let uid: u32 = t.parse().context("UID out of range")?;
        return Ok(Resolved::Uid(appid(uid)));
    }
    match installed.iter().find(|(pkg, _)| pkg == t) {
        Some((_, uid)) => Ok(Resolved::Uid(*uid)),
        None => Ok(Resolved::NotInstalled),
    }
}

pub fn expand(entry: &str, installed: &[(String, u32)]) -> Result<Vec<(String, u32)>> {
    let e = entry.trim();
    if let Some(pat) = Pattern::parse(e) {
        let pat = pat?;
        return Ok(installed
            .iter()
            .filter(|(pkg, _)| pat.matches(pkg))
            .cloned()
            .collect());
    }
    match resolve_in(e, installed)? {
        Resolved::Uid(uid) => Ok(vec![(e.to_string(), uid)]),
        Resolved::NotInstalled => Ok(Vec::new()),
    }
}

pub fn is_pattern(entry: &str) -> bool {
    entry.contains('*')
}

pub fn resolve(target: &str) -> Result<Resolved> {
    let t = target.trim();
    if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
        let uid: u32 = t.parse().context("UID out of range")?;
        return Ok(Resolved::Uid(appid(uid)));
    }
    match uid_for_package(t)? {
        Some(uid) => Ok(Resolved::Uid(appid(uid))),
        None => Ok(Resolved::NotInstalled),
    }
}

pub fn resolve_early(target: &str, cache: &BTreeMap<String, u32>) -> Result<Resolved> {
    if let Some(uid) = cache.get(target.trim()) {
        return Ok(Resolved::Uid(*uid));
    }
    resolve(target)
}

pub fn package_for_uid(uid: u32) -> Option<String> {
    parse_package_for_uid(&fs::read_to_string(PACKAGES_LIST).ok()?, uid)
}

fn parse_package_for_uid(list: &str, uid: u32) -> Option<String> {
    for line in list.lines() {
        let mut cols = line.split(' ');
        let pkg = cols.next()?;
        if cols.next().and_then(|c| c.parse::<u32>().ok()).map(appid) == Some(appid(uid)) {
            return Some(pkg.to_string());
        }
    }
    None
}

/// `Ok(None)` means the list was read and the package is not in it. A list we could not
/// read is an error, not an absent package.
///
/// Swallowing the error made `nomount uid block <pkg>` answer "saved - not installed now,
/// will apply when it is" and exit 0 for an app that was installed and running, and made
/// the boot pass report "hidden 0, not installed N, failed 0". `installed_packages()`
/// returns an Option for exactly this distinction; this was the one path that dropped it.
fn uid_for_package(pkg: &str) -> Result<Option<u32>> {
    let list = fs::read_to_string(PACKAGES_LIST)
        .with_context(|| format!("read {PACKAGES_LIST}"))?;
    Ok(parse_uid_for_package(&list, pkg))
}

fn parse_uid_for_package(list: &str, pkg: &str) -> Option<u32> {
    for line in list.lines() {
        let mut cols = line.split(' ');
        if cols.next() == Some(pkg) {
            if let Some(uid) = cols.next().and_then(|c| c.parse::<u32>().ok()) {
                return Some(uid);
            }
        }
    }
    None
}

/// The legacy file is also the module skip list. A module id, installed or not, is not an
/// app: apps there are package names, globs over them, or appids.
pub(crate) fn legacy_app(e: &str) -> bool {
    !Path::new(MODULES_DIR).join(e).is_dir() && (e.contains('.') || e.bytes().all(|b| b.is_ascii_digit()))
}

fn migrate_legacy() {
    if Path::new(BLOCKLIST_PATH).exists() {
        return;
    }
    let Ok(raw) = fs::read_to_string(LEGACY_PATH) else { return };
    let entries = parse_blocklist(&raw);
    if entries.is_empty() {
        return;
    }
    let apps: Vec<String> = entries.into_iter().filter(|e| legacy_app(e)).collect();
    let _ = write_lines(BLOCKLIST_PATH, &apps);
}

fn load(migrate: bool) -> Result<Vec<String>> {
    if migrate {
        migrate_legacy();
    }
    let raw = match fs::read_to_string(BLOCKLIST_PATH) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Nothing migrated yet: read the legacy file in place rather than writing one, so a
            // report still sees the real hide list without changing anything.
            return match fs::read_to_string(LEGACY_PATH) {
                Ok(legacy) => Ok(parse_blocklist(&legacy).into_iter().filter(|e| legacy_app(e)).collect()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
                Err(e) => Err(e).with_context(|| format!("read {LEGACY_PATH}")),
            };
        }
        Err(e) => return Err(e).context("read hide list"),
    };
    Ok(parse_blocklist(&raw))
}

pub fn read() -> Result<Vec<String>> {
    load(true)
}

/// For the diagnostics. `check` is a read-only verb and used to create the hide-list file as a
/// side effect of looking at it, through the legacy migration hidden inside `read`.
pub fn read_for_report() -> Result<Vec<String>> {
    load(false)
}

fn parse_blocklist(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in crate::statefile::list_entries(raw) {
        if !out.iter().any(|x| x == e) {
            out.push(e.to_string());
        }
    }
    out
}

fn write_lines(path: &str, entries: &[String]) -> Result<()> {
    let mut body = String::new();
    for e in entries {
        body.push_str(e);
        body.push('\n');
    }
    crate::statefile::write_atomic(path, body).with_context(|| format!("write {path}"))
}

fn write(entries: &[String]) -> Result<()> {
    write_lines(BLOCKLIST_PATH, entries)
}

fn check_entry(e: &str) -> Result<()> {
    if e.is_empty() || e.starts_with('#') || e.contains(['\n', '\r', '\t']) {
        anyhow::bail!(
            "{e:?} cannot be a hide-list entry (blank, a comment, or carrying a newline or tab) \
 - it would be dropped again on the next read"
        );
    }
    // ":" is the DenyList mirror's key prefix; a stored "ksu:pkg" resolved from that row.
    if e.contains(':') {
        anyhow::bail!("{e:?} cannot be a hide-list entry - no package name carries a ':'");
    }
    Ok(())
}

pub fn add_many(entries: &[String]) -> Result<usize> {
    let _pass = crate::mount::edit_lock()?;
    let mut list = read()?;
    let mut added = 0;
    for e in entries {
        let e = e.trim();
        check_entry(e)?;
        if list.iter().any(|x| x == e) {
            continue;
        }
        list.push(e.to_string());
        added += 1;
    }
    if added > 0 {
        write(&list)?;
    }
    Ok(added)
}

pub fn cache_replace(map: &BTreeMap<String, u32>) {
    cache_write(map);
}

pub fn add(entry: &str) -> Result<bool> {
    let _pass = crate::mount::edit_lock()?;
    let e = entry.trim().to_string();
    check_entry(&e)?;
    let mut list = read()?;
    if list.contains(&e) {
        return Ok(false);
    }
    list.push(e);
    write(&list)?;
    Ok(true)
}

pub fn remove(entry: &str) -> Result<bool> {
    let _pass = crate::mount::edit_lock()?;
    let e = entry.trim();
    let mut list = read()?;
    let before = list.len();
    list.retain(|x| x != e);
    if list.len() == before {
        return Ok(false);
    }
    write(&list)?;
    cache_forget(e);
    Ok(true)
}

/// `None` means the mirror is there and could not be read. That is NOT the same answer as
/// "nothing is mirrored": a caller that cannot tell the two apart will overwrite the file
/// with whatever it can resolve right now, erasing the record of every appid an earlier
/// pass hid. A MISSING file really is empty -- that is every first boot -- so it answers
/// `Some(empty)`, and only a file that exists and will not read answers `None`.
pub fn cache_read_checked() -> Option<BTreeMap<String, u32>> {
    let raw = match fs::read_to_string(CACHE_PATH) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(_) => return None,
    };
    Some(parse_cache(&raw))
}

fn parse_cache(raw: &str) -> BTreeMap<String, u32> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('\t') {
            if let Ok(uid) = v.trim().parse::<u32>() {
                map.insert(k.trim().to_string(), appid(uid));
            }
        }
    }
    map
}

pub fn cache_read() -> BTreeMap<String, u32> {
    cache_read_checked().unwrap_or_default()
}

fn cache_write(map: &BTreeMap<String, u32>) {
    let mut body = String::new();
    for (k, v) in map {
        body.push_str(k);
        body.push('\t');
        body.push_str(&v.to_string());
        body.push('\n');
    }
    // Swallowing this silently staled the resolved-appid mirror: the next early-boot pass
    // reads the old file, re-applies stale appids, and nothing ever said the write failed.
    if let Err(e) = crate::statefile::write_atomic(CACHE_PATH, body) {
        eprintln!(
            "nomount: could not update {CACHE_PATH} ({e}) - the resolved-appid mirror is stale, \
             so an early-boot pass may re-apply the previous appids until this is fixed"
        );
    }
}

pub fn cache_put(entry: &str, uid: u32) {
    // Rewriting an unreadable mirror as one entry would drop every appid it records.
    let Some(mut map) = cache_read_checked() else {
        eprintln!("nomount: {CACHE_PATH} is unreadable - not recording {entry}");
        return;
    };
    if map.insert(entry.trim().to_string(), appid(uid)) != Some(appid(uid)) {
        cache_write(&map);
    }
}

pub fn cache_forget(entry: &str) {
    let mut map = cache_read();
    if map.remove(entry.trim()).is_some() {
        cache_write(&map);
    }
}

pub const DEFAULT_HIDE_ISOLATED: u32 = 3;

/// Appids shown until the next reboot: the boot id, then one appid per line.
const PAUSED_PATH: &str = "/data/adb/nomount/uidpaused";

fn parse_paused(raw: &str, boot: &str) -> Vec<u32> {
    let mut l = raw.lines();
    if boot.is_empty() || l.next() != Some(boot) {
        return Vec::new();
    }
    l.filter_map(|x| x.trim().parse().ok()).collect()
}

/// Empty when the file is another boot's or cannot be read: then the app stays hidden.
pub fn paused() -> Vec<u32> {
    let Ok(raw) = fs::read_to_string(PAUSED_PATH) else { return Vec::new() };
    parse_paused(&raw, &crate::absorb::boot_id().unwrap_or_default())
}

pub fn set_paused(id: u32, on: bool) -> Result<()> {
    let mut ids = paused();
    if ids.contains(&id) == on {
        return Ok(());
    }
    ids.retain(|x| *x != id);
    if on {
        ids.push(id);
    }
    if ids.is_empty() {
        return fs::remove_file(PAUSED_PATH).with_context(|| format!("remove {PAUSED_PATH}"));
    }
    let boot = crate::absorb::boot_id().context("this boot's id could not be read")?;
    let body = ids.iter().fold(boot, |b, i| format!("{b}\n{i}")) + "\n";
    crate::statefile::write_atomic(PAUSED_PATH, body).with_context(|| format!("write {PAUSED_PATH}"))
}

/// When the engine was told to hide an app, this boot: the boot id, then `<appid> <seconds since
/// boot>` per line. An app started before that has seen the modules' files.
const SINCE_PATH: &str = "/data/adb/nomount/uidsince";

fn parse_since(raw: &str, boot: &str) -> BTreeMap<u32, f64> {
    let mut l = raw.lines();
    if boot.is_empty() || l.next() != Some(boot) {
        return BTreeMap::new();
    }
    l.filter_map(|x| x.split_once(' ').and_then(|(u, t)| Some((u.parse().ok()?, t.parse().ok()?))))
        .collect()
}

fn read_since() -> BTreeMap<u32, f64> {
    let Ok(raw) = fs::read_to_string(SINCE_PATH) else { return BTreeMap::new() };
    parse_since(&raw, &crate::absorb::boot_id().unwrap_or_default())
}

/// None: hidden before this record began, or not hidden.
pub fn hidden_since(id: u32) -> Option<f64> {
    read_since().get(&id).copied()
}

/// Seconds since boot.
pub fn uptime() -> Option<f64> {
    fs::read_to_string("/proc/uptime").ok()?.split_whitespace().next()?.parse().ok()
}

/// Each app with the time its own block went through. Only for `nomount why`, so a record that
/// cannot be written stops nothing.
pub fn note_hidden(at: &[(u32, f64)]) {
    let (Some(boot), false) = (crate::absorb::boot_id(), at.is_empty()) else { return };
    let _ = crate::statefile::write_atomic(SINCE_PATH, since_body(&boot, read_since(), at));
}

fn since_body(boot: &str, mut since: BTreeMap<u32, f64>, at: &[(u32, f64)]) -> String {
    since.extend(at.iter().map(|(u, t)| (appid(*u), *t)));
    since.iter().fold(boot.to_string(), |b, (u, t)| format!("{b}\n{u} {t}")) + "\n"
}

/// Keys the Suite writes to `uidhide.conf`. A read-modify-write keeps the others,
/// so setting one knob cannot silently reset another.
pub const KSU_KEY_PREFIX: &str = "ksu:";

fn conf_value(raw: &str, key: &str) -> Option<String> {
    raw.lines().find_map(|line| {
        // `key = value` as well as `key=value`: the shell reader allows the spaces, and the
        // two disagreeing turned one knob on for uidwatch and off for `uid apply`.
        line.trim()
            .strip_prefix(key)
            .map(str::trim_start)
            .and_then(|r| r.strip_prefix('='))
            .map(|v| v.trim().to_string())
    })
}

/// `None` when uidhide.conf is there and could not be read. Absent is `Some("")`, where
/// every knob takes its default -- that is what a fresh install has.
///
/// Folding the two together is not safe here. `follow_ksu_denylist` defaults to false, so
/// an unreadable config reads as "stop following the DenyList", every appid it covers
/// drops out of the desired set, and the retire pass un-hides all of them while reporting
/// success. `parse_hide_isolated` right below fails the other way, to its default, which
/// is why only this one needed the distinction.
fn conf_read() -> Option<String> {
    match fs::read_to_string(CONF_PATH) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(String::new()),
        Err(_) => None,
    }
}

fn parse_hide_isolated(raw: &str) -> u32 {
    conf_value(raw, "hide_isolated")
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|n| *n <= 3)
        .unwrap_or(DEFAULT_HIDE_ISOLATED)
}

fn parse_follow_ksu(raw: &str) -> bool {
    conf_value(raw, "follow_ksu_denylist")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

pub fn hide_isolated() -> u32 {
    // Fails closed: an unreadable config hides BOTH isolated pools, the stricter setting.
    parse_hide_isolated(&conf_read().unwrap_or_default())
}

/// `None` means the setting could not be read. Callers must not treat that as `false`.
pub fn follow_ksu_denylist() -> Option<bool> {
    conf_read().map(|raw| parse_follow_ksu(&raw))
}

fn write_conf(isolated: u32, follow_ksu: bool) -> Result<()> {
    crate::statefile::write_atomic(
        CONF_PATH,
        format!(
            "# NoMount per-UID hiding settings\nhide_isolated={isolated}\n\
             follow_ksu_denylist={}\n",
            u8::from(follow_ksu)
        ),
    )
    .context("write uidhide.conf")
}

// Both knobs live in one file, so setting either rewrites the whole thing. Reading it
// blind would write the OTHER knob's default over whatever the user had chosen, so a
// config we cannot read is a refusal rather than a silent reset.
const CONF_UNREADABLE: &str =
    "read uidhide.conf -- refusing to rewrite it, which would reset the other setting";

pub fn set_hide_isolated(mode: u32) -> Result<()> {
    let raw = conf_read().context(CONF_UNREADABLE)?;
    write_conf(mode, parse_follow_ksu(&raw))
}

pub fn set_follow_ksu_denylist(on: bool) -> Result<()> {
    let raw = conf_read().context(CONF_UNREADABLE)?;
    write_conf(parse_hide_isolated(&raw), on)
}

pub fn ksu_pkg(key: &str) -> Option<&str> {
    key.strip_prefix(KSU_KEY_PREFIX)
}

/// The apps KernelSU says to umount modules for, keyed so they cannot collide with a
/// hide-list entry. `None` means the kernel did not answer: the caller must treat that
/// as unread and retire nothing, never as an empty DenyList.
pub fn ksu_denylist(installed: &[(String, u32)]) -> Option<Vec<(String, u32)>> {
    if !crate::ksu::available() {
        return None;
    }
    let users = crate::ghost::device_user_ids();
    let global = crate::ksu::global_umount_default();
    let mut out = Vec::new();
    for (pkg, uid) in installed {
        if *uid < FIRST_APP_APPID {
            continue;
        }
        if umount_in_any_user(*uid, &users, global, crate::ksu::uid_should_umount)? {
            out.push((format!("{KSU_KEY_PREFIX}{pkg}"), *uid));
        }
    }
    Some(out)
}

/// Whether KernelSU umounts modules for any user's copy of `uid`'s app.
pub fn ksu_umounts_app(uid: u32) -> Option<bool> {
    if !crate::ksu::available() {
        return None;
    }
    umount_in_any_user(
        uid,
        &crate::ghost::device_user_ids(),
        crate::ksu::global_umount_default(),
        crate::ksu::uid_should_umount,
    )
}

/// KernelSU keys a profile by the exact uid and the manager writes one per user, so umount can
/// sit on a work-profile or clone copy alone. User 0's answer stands when it is true or when the
/// global default is not known to be off: with it on, user 0's false is an explicit opt-out and
/// every profile-less copy elsewhere answers true by default.
fn umount_in_any_user(
    uid: u32,
    users: &[u32],
    global_default: Option<bool>,
    ask: impl Fn(u32) -> Option<bool>,
) -> Option<bool> {
    let base = appid(uid);
    let own = ask(base)?;
    if own || global_default != Some(false) {
        return Some(own);
    }
    for u in users.iter().filter(|u| **u != 0) {
        let Some(raw) = u.checked_mul(PER_USER_RANGE).and_then(|b| b.checked_add(base)) else {
            continue;
        };
        if ask(raw)? {
            return Some(true);
        }
    }
    Some(false)
}

#[cfg(test)]
mod tests {
    use super::{parse_cache, parse_since, resolve_appid_list_in, since_body, umount_in_any_user, DENY_MAX};

    #[test]
    fn when_an_app_was_hidden_counts_only_for_this_boot() {
        let raw = "b1\n10123 81.25\nodd\n10456 7\n";
        let v = parse_since(raw, "b1");
        assert_eq!((v.len(), v.get(&10123), v.get(&10456)), (2, Some(&81.25), Some(&7.0)));
        assert!(parse_since(raw, "b2").is_empty(), "another boot's times say nothing");
        assert!(parse_since("\n10123 1\n", "").is_empty(), "the boot id could not be read");
    }

    #[test]
    fn apps_hidden_in_one_run_keep_their_own_times() {
        let old = [(10123, 3.0), (10456, 4.0)].into();
        let body = since_body("b1", old, &[(1_010_123, 80.5), (10789, 81.25)]);
        assert_eq!(body, "b1\n10123 80.5\n10456 4\n10789 81.25\n");
        assert_eq!(parse_since(&body, "b1").len(), 3);
    }

    #[test]
    fn a_denylist_entry_on_a_secondary_users_copy_hides_the_app() {
        let users = [0, 10, 95];
        let only_clone = |u: u32| Some(u == 9_510_500);
        assert_eq!(umount_in_any_user(10500, &users, Some(false), only_clone), Some(true));
        assert_eq!(umount_in_any_user(10500, &users, Some(false), |_| Some(false)), Some(false));
        assert_eq!(umount_in_any_user(1_010_500, &users, Some(false), |u| Some(u == 10500)), Some(true));
    }

    #[test]
    fn with_the_global_default_on_user_0s_opt_out_stands() {
        let users = [0, 10];
        let opted_out_in_0 = |u: u32| Some(u != 10500);
        assert_eq!(umount_in_any_user(10500, &users, Some(true), opted_out_in_0), Some(false));
        assert_eq!(umount_in_any_user(10500, &users, None, opted_out_in_0), Some(false));
        assert_eq!(umount_in_any_user(10500, &users, Some(false), opted_out_in_0), Some(true));
    }

    #[test]
    fn an_unanswered_question_is_unread_not_false() {
        let users = [0, 10];
        assert_eq!(umount_in_any_user(10500, &users, Some(false), |_| None), None);
        assert_eq!(
            umount_in_any_user(10500, &users, Some(false), |u| (u == 10500).then_some(false)),
            None
        );
    }

    #[test]
    fn the_mirror_is_parsed_per_appid_and_a_bad_row_is_dropped_not_fatal() {
        let m = parse_cache("com.a\t10500\ncom.b\t1010600\njunk\ncom.c\tnotanumber\n");
        assert_eq!(m.get("com.a"), Some(&10500));
        assert_eq!(m.get("com.b"), Some(&10600), "a secondary user's uid is the same appid");
        assert_eq!(m.len(), 2, "a row without a tab or without a number is skipped: {m:?}");
        assert!(parse_cache("").is_empty(), "a missing mirror parses as empty, not as a fault");
    }

    fn pm() -> Vec<(String, u32)> {
        vec![
            ("com.google.android.gms".to_string(), 10397),
            ("com.android.vending".to_string(), 10170),
            ("com.google.android.gms.supervision".to_string(), 1010159),
        ]
    }

    #[test]
    fn a_redacted_run_does_not_name_an_uninstalled_apkscope_entry() {
        use super::unmatched_note;
        assert_eq!(unmatched_note(&[], false), None);
        let named = unmatched_note(&["com.some.detector"], false).expect("a note");
        assert!(named.contains("com.some.detector matches no installed package"), "{named}");
        let one = unmatched_note(&["com.some.detector"], true).expect("a note");
        assert!(!one.contains("com.some.detector"), "{one}");
        assert!(one.contains("1 entry matches"), "{one}");
        let two = unmatched_note(&["com.a.b", "*.detector"], true).expect("a note");
        assert!(!two.contains("com.a.b") && !two.contains("detector"), "{two}");
        assert!(two.contains("2 entries match"), "{two}");
    }

    #[test]
    fn an_absent_or_comment_only_apkscope_means_off() {
        use super::apk_scope_from;
        assert!(apk_scope_from("", &pm()).expect("ok").is_empty());
        assert!(apk_scope_from("# nothing here\n\n", &pm()).expect("ok").is_empty());
    }

    /// Comments and blank lines are skipped, names resolve, and the result is the
    /// canonical sorted set the engine demands.
    #[test]
    fn apkscope_reads_a_commented_package_list() {
        use super::apk_scope_from;
        let raw = "# apps that must not see absorbed APKs\n\
                   com.google.android.gms\n\
                   \n\
                   com.android.vending\n";
        assert_eq!(apk_scope_from(raw, &pm()).expect("ok"), vec![10170, 10397]);
    }

    /// A list naming something unresolvable must be an Err, not an empty Vec: empty
    /// would serve the patched APK to the app being hidden from.
    #[test]
    fn an_unresolvable_apkscope_is_an_error_not_silently_off() {
        use super::apk_scope_from;
        assert!(apk_scope_from("com.google.android.gms\n", &[]).is_err(), "no package list");
        assert!(apk_scope_from("*[\n", &pm()).is_err(), "a malformed pattern");
        let nine: String = (10001..=10009).map(|n| format!("{n}\n")).collect();
        assert!(apk_scope_from(&nine, &pm()).is_err(), "over DENY_MAX");
    }

    #[test]
    fn a_conf_key_reads_the_same_with_spaces_around_the_equals() {
        assert_eq!(super::conf_value("follow_ksu_denylist = 1\n", "follow_ksu_denylist").as_deref(), Some("1"));
        assert_eq!(super::conf_value("follow_ksu_denylist=0\n", "follow_ksu_denylist").as_deref(), Some("0"));
        assert_eq!(super::conf_value("follow_ksu_denylist_x=1\n", "follow_ksu_denylist"), None);
    }

    #[test]
    fn an_uninstalled_apkscope_entry_is_skipped_not_fatal() {
        use super::apk_scope_from;
        assert_eq!(
            apk_scope_from("com.not.installed\ncom.google.android.gms\n", &pm()).expect("ok"),
            vec![10397],
            "the installed app is still excluded"
        );
        assert!(apk_scope_from("com.not.installed\n", &pm()).expect("ok").is_empty());
    }

    #[test]
    fn a_package_name_becomes_its_appid() {
        let got = resolve_appid_list_in("com.google.android.gms", &pm()).expect("resolved");
        assert_eq!(got, vec![10397]);
    }

    /// The whole point of the appid model: a package installed in a secondary user
    /// normalises to the SAME appid, so one rule covers it everywhere.
    #[test]
    fn a_secondary_user_package_normalises_to_its_appid() {
        let got =
            resolve_appid_list_in("com.google.android.gms.supervision", &pm()).expect("resolved");
        assert_eq!(got, vec![10159], "1010159 must normalise to appid 10159");
    }

    #[test]
    fn mixed_names_and_appids_come_back_sorted_and_unique() {
        let got = resolve_appid_list_in("com.google.android.gms,10170,10397", &pm())
            .expect("resolved");
        assert_eq!(got, vec![10170, 10397], "sorted, and the duplicate 10397 folded");
    }

    /// A raw uid is refused rather than normalised: it usually means the caller thinks
    /// the exclusion is per-user, and silently widening it would hide that mistake.
    #[test]
    fn a_raw_uid_is_refused_with_the_appid_to_use() {
        let why = resolve_appid_list_in("1010397", &pm()).expect_err("must refuse");
        let msg = why.to_string();
        assert!(msg.contains("raw uid"), "{msg}");
        assert!(msg.contains("10397"), "the message must name the appid to use: {msg}");
    }

    #[test]
    fn an_unknown_package_is_refused_not_silently_dropped() {
        let why = resolve_appid_list_in("com.not.installed", &pm()).expect_err("must refuse");
        assert!(why.to_string().contains("no installed package"), "{why}");
    }

    #[test]
    fn more_than_the_engine_holds_is_refused() {
        let spec = (1..=(DENY_MAX as u32 + 1))
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let why = resolve_appid_list_in(&spec, &pm()).expect_err("must refuse");
        assert!(why.to_string().contains("at most"), "{why}");
    }

    #[test]
    fn an_empty_entry_is_refused() {
        assert!(resolve_appid_list_in("10397,,10170", &pm()).is_err());
    }
    use super::*;

    #[test]
    fn setting_one_conf_knob_keeps_the_other() {
        let raw = "# NoMount per-UID hiding settings\nhide_isolated=1\nfollow_ksu_denylist=1\n";
        assert_eq!(parse_hide_isolated(raw), 1);
        assert!(parse_follow_ksu(raw));
        // An absent key is the default, not a parse failure of the whole file.
        assert_eq!(parse_hide_isolated("follow_ksu_denylist=1\n"), DEFAULT_HIDE_ISOLATED);
        assert!(!parse_follow_ksu("hide_isolated=0\n"));
    }

    #[test]
    fn the_ksu_knob_takes_words_and_digits_and_defaults_off() {
        for on in ["1", "true", "yes", "on", "ON", "True"] {
            assert!(parse_follow_ksu(&format!("follow_ksu_denylist={on}\n")), "{on}");
        }
        for off in ["0", "false", "no", "off", "", "maybe"] {
            assert!(!parse_follow_ksu(&format!("follow_ksu_denylist={off}\n")), "{off}");
        }
        assert!(!parse_follow_ksu(""));
    }

    #[test]
    fn a_ksu_key_cannot_be_mistaken_for_a_package_entry() {
        let key = format!("{KSU_KEY_PREFIX}com.example.app");
        assert_eq!(ksu_pkg(&key), Some("com.example.app"));
        assert_eq!(ksu_pkg("com.example.app"), None);
        // The prefix carries a ':', which check_entry refuses to store in the hide list.
        assert!(Pattern::parse(&key).is_none());
    }

    #[test]
    fn reading_for_a_report_never_creates_the_hide_list() {
        // check is read-only; the legacy migration used to run inside read() and write the
        // file as a side effect of diagnosing it.
        let src = include_str!("blocklist.rs");
        let body = src.split("pub fn read_for_report").nth(1).unwrap();
        let first = body.split("}
").next().unwrap();
        assert!(
            first.contains("load(false)"),
            "read_for_report must not migrate: {first}"
        );
        let rd = src.split("pub fn read()").nth(1).unwrap().split("}
").next().unwrap();
        assert!(rd.contains("load(true)"), "read() still migrates for the mutating verbs");
    }

    const LIST: &str = "com.foo 10123 0 /data/user/0/com.foo default none 0 34 1 @null\n\
me.garfieldhan.holmes 10471 0 /data/user/0/me.garfieldhan.holmes default 3003 0 35 1 @null\n";

    #[test]
    fn uid_for_known_and_unknown_package() {
        assert_eq!(parse_uid_for_package(LIST, "com.foo"), Some(10123));
        assert_eq!(parse_uid_for_package(LIST, "me.garfieldhan.holmes"), Some(10471));
        assert_eq!(parse_uid_for_package(LIST, "com.absent"), None);
    }

    #[test]
    fn package_for_known_and_unknown_uid() {
        assert_eq!(parse_package_for_uid(LIST, 10471).as_deref(), Some("me.garfieldhan.holmes"));
        assert_eq!(parse_package_for_uid(LIST, 10123).as_deref(), Some("com.foo"));
        assert_eq!(parse_package_for_uid(LIST, 99999), None);
    }

    #[test]
    fn package_for_uid_matches_a_clone_of_the_same_app() {
        assert_eq!(parse_package_for_uid(LIST, 1_010_471).as_deref(), Some("me.garfieldhan.holmes"));
    }

    #[test]
    fn resolve_numeric_target_is_uid_without_io() {
        match resolve(" 10123 ").unwrap() {
            Resolved::Uid(u) => assert_eq!(u, 10123),
            _ => panic!("numeric target should resolve to a UID"),
        }
    }

    #[test]
    fn resolve_normalises_a_clone_uid_to_its_appid() {
        match resolve("1010471").unwrap() {
            Resolved::Uid(u) => assert_eq!(u, 10471),
            _ => panic!("numeric target should resolve to a UID"),
        }
    }

    #[test]
    fn a_pause_ends_with_the_boot() {
        assert_eq!(parse_paused("b1\n10123\n10456\n", "b1"), [10123, 10456]);
        assert!(parse_paused("b1\n10123\n", "b2").is_empty());
        assert!(parse_paused("\n10123\n", "").is_empty(), "no boot id to compare");
        assert!(parse_paused("", "b1").is_empty());
    }

    #[test]
    fn appid_normalisation() {
        assert_eq!(appid(10471), 10471);
        assert_eq!(appid(1_010_471), 10471);
        assert_eq!(appid(99_020), 99_020);
        assert_eq!(appid(2000), 2000);
        assert_eq!(appid(20397), 10397, "an SDK-sandbox uid is its app");
        assert_eq!(appid(1_020_397), 10397);
        assert_eq!(appid(19_999), 19_999);
        assert_eq!(appid(30_000), 30_000);
    }

    #[test]
    fn blocklist_trims_dedups_and_skips_comments_blanks() {
        let raw = "# a comment\n\ncom.foo\n  com.bar  \ncom.foo\n\n# trailing\n";
        assert_eq!(parse_blocklist(raw), vec!["com.foo".to_string(), "com.bar".to_string()]);
    }

    #[test]
    fn empty_or_comment_only_blocklist_is_empty() {
        assert!(parse_blocklist("").is_empty());
        assert!(parse_blocklist("# only\n\n   \n").is_empty());
    }

    fn pat(s: &str) -> Pattern {
        Pattern::parse(s).expect("is a glob").expect("is well formed")
    }

    #[test]
    fn plain_names_and_uids_are_not_globs() {
        assert!(Pattern::parse("com.example.app").is_none());
        assert!(Pattern::parse("10487").is_none());
        assert!(!is_pattern("com.example.app"));
        assert!(is_pattern("*.duckdetector"));
    }

    #[test]
    fn each_anchor_form_matches_only_where_it_should() {
        assert!(matches!(pat("me.garfieldhan.*"), Pattern::Prefix(_)));
        assert!(matches!(pat("*.duckdetector"), Pattern::Suffix(_)));
        assert!(matches!(pat("*chunqiu*"), Pattern::Contains(_)));

        assert!(pat("me.garfieldhan.*").matches("me.garfieldhan.holmes"));
        assert!(!pat("me.garfieldhan.*").matches("com.me.garfieldhan.x"));

        assert!(pat("*.duckdetector").matches("com.whatever.duckdetector"));
        assert!(!pat("*.duckdetector").matches("com.duckdetector.app"));

        assert!(pat("*chunqiu*").matches("io.chunqiu.detector"));
        assert!(!pat("*chunqiu*").matches("com.google.android.gms"));
    }

    #[test]
    fn globs_that_are_too_broad_are_refused() {
        for bad in ["*", "**", "*a*", "*ab*", "*abc*", "a*"] {
            let parsed = Pattern::parse(bad).expect("is a glob");
            assert!(parsed.is_err(), "{bad} should have been refused");
        }
        assert!(Pattern::parse("*abcd*").expect("is a glob").is_ok());
    }

    #[test]
    fn a_star_in_the_middle_is_refused_rather_than_half_honoured() {
        let parsed = Pattern::parse("com.*.detector").expect("is a glob");
        assert!(parsed.is_err());
    }

    /// The refusal reason is printed verbatim by the REDACTING branch in
    /// cli/handlers.rs, so it must not name the entry. It used to be built as
    /// "{e:?}: ..." , which made "skipping an invalid hide-list glob: ..." carry the
    /// package glob the user is hiding behind - as revealing as the unredacted line.
    #[test]
    fn a_refusal_reason_never_names_the_entry_it_refused() {
        for bad in ["*", "**", "*a*", "*abc*", "com.*.detector", "*mybank*x*"] {
            let err = Pattern::parse(bad)
                .expect("is a glob")
                .expect_err("should be refused");
            let text = format!("{err:#}");
            assert!(
                !text.contains(bad),
                "the reason for refusing {bad:?} repeats it back: {text:?}"
            );
        }
    }

    #[test]
    fn expand_returns_every_installed_match_for_a_glob() {
        let installed = vec![
            ("me.garfieldhan.holmes".to_string(), 10001u32),
            ("com.acme.duckdetector".to_string(), 10002),
            ("com.google.android.gms".to_string(), 10003),
        ];
        let hits = expand("*.duckdetector", &installed).unwrap();
        assert_eq!(hits, vec![("com.acme.duckdetector".to_string(), 10002)]);

        let hits = expand("me.garfieldhan.*", &installed).unwrap();
        assert_eq!(hits.len(), 1);

        assert!(expand("*.nosuchthing", &installed).unwrap().is_empty());
        assert!(expand("*", &installed).is_err());
    }

    #[test]
    fn resolve_in_agrees_with_resolve_without_touching_the_disk() {
        let installed = vec![("com.a".to_string(), 10123u32), ("com.b".to_string(), 10456)];
        assert!(matches!(resolve_in("com.a", &installed).unwrap(), Resolved::Uid(10123)));
        assert!(matches!(resolve_in("1010456", &installed).unwrap(), Resolved::Uid(10456)));
        assert!(matches!(resolve_in("com.gone", &installed).unwrap(), Resolved::NotInstalled));
        assert!(resolve_in("99999999999", &installed).is_err());
    }

    #[test]
    fn an_unusable_package_map_is_none_not_an_empty_device() {
        assert!(installed_from("").is_none());
        assert!(installed_from("\n\n").is_none());
        assert!(installed_from("garbage-with-no-columns").is_none());
        assert!(installed_from("com.a 10123 0 /data/user/0/com.a default none 0\n").is_some());
    }

    #[test]
    fn parse_installed_reads_packages_list_columns_and_normalises_appid() {
        let body = "com.a 10123 0 /data/user/0/com.a default:targetSdk=34 none 0\n\
                    com.b 1010456 1 /data/user/0/com.b default 3003 0\n\
                    garbage\n";
        let got = parse_installed(body);
        assert_eq!(got, vec![("com.a".to_string(), 10123), ("com.b".to_string(), 10456)]);
    }
}
