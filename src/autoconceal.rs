//! What another module hides from the apps on the hide list (HMA does), asked of Android.
//!
//! `list packages` is answered per calling uid, so root's list minus the one a hide-listed
//! app gets is what is hidden from that app. Those apps have to read as idle too, or their
//! uid has tasks and no package.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::blocklist::appid;
use crate::nm::Nm;

/// `boot <id>`, then `<asked appid> <empty since> <hidden appid>...` per line. This boot's only.
const SAVED: &str = "/data/adb/nomount/.uidconceal.auto";
const REQUEST: &str = "/data/adb/nomount/request/conceal";
/// Held from the first question until the answers are saved: an older round must not
/// overwrite a newer one.
const TURN: &str = "/data/adb/nomount/.conceal.lock";
const TURN_WAIT: Duration = Duration::from_secs(15);

const APPS: std::ops::Range<u32> = 10_000..20_000;

const ONE_ANSWER: Duration = Duration::from_secs(10);
/// For all of them. The scripts give the whole sync at least 60 s.
const ALL_ANSWERS: Duration = Duration::from_secs(30);

/// Seconds between two answers that nothing is hidden before the last list goes. HMA may
/// only not be up yet.
const EMPTY_FOR: u64 = 45;

type Packages = BTreeMap<String, u32>;
type Rows = BTreeMap<u32, Row>;

/// One app's last answer.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Row {
    hidden: BTreeSet<u32>,
    /// Uptime at which it first saw nothing hidden, 0 while it does.
    empty_since: u64,
}

#[derive(Debug, Default)]
pub struct Asked {
    /// The apps on the hide list when this round started.
    callers: BTreeSet<u32>,
    /// Those that can no longer be asked.
    gone: BTreeSet<u32>,
    installed: BTreeSet<u32>,
    rows: BTreeMap<u32, BTreeSet<u32>>,
    asked: usize,
    running: usize,
    failed: usize,
    /// Another round was still asking.
    busy: bool,
    /// Released with the answers.
    _turn: Option<std::fs::File>,
}

fn packages_in(out: &str) -> Packages {
    out.lines()
        .filter_map(|l| {
            let (name, uid) = l.trim().strip_prefix("package:")?.split_once(" uid:")?;
            Some((name.trim().to_string(), uid.split(',').next()?.trim().parse().ok()?))
        })
        .collect()
}

/// Overlay packages own no process, so they only take room in the kernel's list.
fn overlays_in(out: &str) -> BTreeSet<String> {
    out.lines()
        .filter_map(|l| ["[x] ", "[ ] ", "--- "].iter().find_map(|m| l.trim().strip_prefix(m)))
        .map(|p| p.trim().to_string())
        .collect()
}

/// Whether Android shows this app every package, so that what is missing was hidden.
/// ColorOS and HyperOS also ask the user, with a permission of their own. `None`: no answer.
fn sees_every_package(dump: &str) -> Option<bool> {
    dump.contains("Package [").then(|| {
        dump.contains("android.permission.QUERY_ALL_PACKAGES: granted=true")
            && !dump.contains("permission.GET_INSTALLED_APPS: granted=false")
    })
}

/// A package without code, like a theme font. An unreadable answer is not one.
fn has_no_code(dump: &str) -> bool {
    let mut flags = dump
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("flags=[") || l.starts_with("pkgFlags=["))
        .peekable();
    flags.peek().is_some() && !flags.any(|l| l.contains(" HAS_CODE "))
}

/// The appids hidden from `caller`, or `None` for an answer that cannot be trusted.
fn hidden_from(
    caller: u32,
    all: &Packages,
    seen: &Packages,
    overlays: &BTreeSet<String>,
) -> Option<BTreeSet<u32>> {
    let visible: BTreeSet<u32> = seen.values().map(|u| appid(*u)).collect();
    if seen.len() * 2 < all.len()
        || !visible.contains(&caller)
        || seen.keys().any(|p| !all.contains_key(p))
    {
        return None;
    }
    Some(
        all.iter()
            .filter(|(p, _)| !seen.contains_key(*p) && !overlays.contains(*p))
            .map(|(_, u)| appid(*u))
            .filter(|a| APPS.contains(a) && !visible.contains(a))
            .collect(),
    )
}

fn parse_saved(raw: &str, boot: &str) -> Rows {
    let mut lines = raw.lines();
    if boot.is_empty() || lines.next().and_then(|l| l.strip_prefix("boot ")) != Some(boot) {
        return Rows::new();
    }
    lines
        .filter_map(|l| {
            let mut f = l.split_ascii_whitespace();
            let caller = f.next()?.parse().ok()?;
            let empty_since = f.next()?.parse().ok()?;
            Some((caller, Row { hidden: f.map_while(|t| t.parse().ok()).collect(), empty_since }))
        })
        .collect()
}

fn render(rows: &Rows, boot: &str) -> String {
    let mut out = format!("boot {boot}\n");
    for (caller, row) in rows {
        out.push_str(&format!("{caller} {}", row.empty_since));
        for h in &row.hidden {
            out.push_str(&format!(" {h}"));
        }
        out.push('\n');
    }
    out
}

/// An app without a usable answer keeps its last one, and so does one that sees nothing
/// hidden until it says so again. One that can no longer be asked goes, as do hidden apps
/// that were uninstalled. `live` is the hide list as it is now, `None` if that is not sure.
fn merge(mut saved: Rows, asked: &Asked, live: Option<&BTreeSet<u32>>, now: u64) -> Rows {
    let listed = |c: &u32| live.is_none_or(|l| l.contains(c));
    saved.retain(|c, _| listed(c) && !asked.gone.contains(c));
    if !asked.installed.is_empty() {
        for row in saved.values_mut() {
            row.hidden.retain(|h| asked.installed.contains(h));
        }
    }
    for (c, hidden) in asked.rows.iter().filter(|(c, _)| listed(c)) {
        if !hidden.is_empty() {
            saved.insert(*c, Row { hidden: hidden.clone(), empty_since: 0 });
        } else if let Some(row) = saved.get_mut(c) {
            if row.empty_since == 0 {
                row.empty_since = now;
            } else if now.saturating_sub(row.empty_since) >= EMPTY_FOR {
                row.hidden.clear();
            }
        }
    }
    saved.retain(|_, r| !r.hidden.is_empty());
    saved
}

fn uptime() -> u64 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split('.').next()?.parse().ok())
        .unwrap_or(0)
}

fn load() -> Rows {
    parse_saved(&std::fs::read_to_string(SAVED).unwrap_or_default(), &crate::guard::boot_id())
}

/// The appids to conceal, from the last answer each of these hide-listed apps got.
pub fn saved(callers: &[u32]) -> BTreeSet<u32> {
    hidden_for(load(), callers)
}

fn hidden_for(rows: Rows, callers: &[u32]) -> BTreeSet<u32> {
    rows.into_iter().filter(|(c, _)| callers.contains(c)).flat_map(|(_, r)| r.hidden).collect()
}

/// How many rounds there were before this one, counted in the lock file.
fn next_round(turn: &mut std::fs::File) -> u64 {
    use std::io::{Read, Seek, Write};
    let mut s = String::new();
    let n: u64 = turn.read_to_string(&mut s).ok().and_then(|_| s.trim().parse().ok()).unwrap_or(0);
    let next = n.wrapping_add(1).to_string();
    let _ = turn.rewind().and_then(|()| turn.set_len(0)).and_then(|()| turn.write_all(next.as_bytes()));
    n
}

/// A different app first each round, so that a short time does not leave out the same ones.
fn in_turn(callers: &BTreeSet<u32>, round: u64) -> Vec<u32> {
    let mut v: Vec<u32> = callers.iter().copied().collect();
    if !v.is_empty() {
        let first = (round % v.len() as u64) as usize;
        v.rotate_left(first);
    }
    v
}

fn answer(prog: &str, args: &[&str], uid: Option<u32>, by: Instant) -> Option<String> {
    let left = by.saturating_duration_since(Instant::now()).min(ONE_ANSWER);
    if left.is_zero() {
        return None;
    }
    let mut cmd = Command::new(prog);
    cmd.args(args);
    if let Some(u) = uid {
        cmd.uid(u).gid(u);
    }
    let o = Nm::run_within(cmd, left, prog).ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

fn dump(pkg: &str, by: Instant) -> Option<String> {
    answer("/system/bin/dumpsys", &["package", pkg], None, by)
}

fn list_packages(uid: Option<u32>, by: Instant) -> Option<Packages> {
    let args = ["package", "list", "packages", "-U", "--user", "0"];
    Some(packages_in(&answer("/system/bin/cmd", &args, uid, by)?)).filter(|p| !p.is_empty())
}

/// The uids that own a process. An app can see a foreign process under its own uid in /proc,
/// so a running one is not asked.
fn running_uids() -> Option<BTreeSet<u32>> {
    let pids = std::fs::read_dir("/proc").ok()?.flatten().filter(|e| {
        e.file_name().to_str().is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
    });
    Some(pids.filter_map(|e| Some(e.metadata().ok()?.uid())).collect())
}

fn take_turn(path: &str, wait: Duration) -> std::io::Result<Option<std::fs::File>> {
    use std::os::unix::{fs::OpenOptionsExt, io::AsRawFd};
    let f = std::fs::OpenOptions::new().create(true).read(true).write(true).truncate(false).mode(0o600).open(path)?;
    let by = Instant::now() + wait;
    loop {
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(f));
        }
        if Instant::now() >= by {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn hide_list(nm: &Nm) -> Option<BTreeSet<u32>> {
    Some(nm.uid_list_live().ok()?.iter().map(|u| appid(*u)).filter(|a| APPS.contains(a)).collect())
}

/// Asks every hide-listed app that may see all packages and is not running. `None`: nobody
/// could be asked, so every saved answer stays.
pub fn ask(nm: &Nm) -> Option<Asked> {
    let by = Instant::now() + ALL_ANSWERS;
    // The manager's WebUI runs commands under an app's filter, which kills a uid change.
    if nm.ghost_present() != Some(true) || crate::audit::probe_blocked_reason().is_some() {
        return None;
    }
    if answer("/system/bin/getprop", &["sys.boot_completed"], None, by)?.trim() != "1" {
        return None;
    }
    // Without a lock file it asks all the same.
    let mut turn = match take_turn(TURN, TURN_WAIT.min(by.saturating_duration_since(Instant::now()))) {
        Ok(None) => return Some(Asked { busy: true, ..Asked::default() }),
        t => t.ok().flatten(),
    };
    let round = turn.as_mut().map_or_else(uptime, next_round);
    let mut out = Asked { callers: hide_list(nm)?, _turn: turn, ..Asked::default() };
    if out.callers.is_empty() {
        return Some(out);
    }
    let all = list_packages(None, by)?;
    out.installed = all.values().map(|u| appid(*u)).collect();
    let overlays = answer("/system/bin/cmd", &["overlay", "list", "--user", "0"], None, by)
        .map(|o| overlays_in(&o))
        .unwrap_or_default();
    // One already concealed was found to have code.
    let mut no_process: BTreeMap<u32, bool> =
        load().into_values().flat_map(|r| r.hidden).map(|h| (h, false)).collect();
    for c in in_turn(&out.callers, round) {
        let asks = match all.iter().find(|(_, u)| **u == c) {
            Some((pkg, _)) => dump(pkg, by).and_then(|d| sees_every_package(&d)),
            None => Some(false),
        };
        match asks {
            Some(true) => {}
            Some(false) => {
                out.gone.insert(c);
                continue;
            }
            None => {
                out.failed += 1;
                continue;
            }
        }
        if running_uids().is_none_or(|r| r.contains(&c)) {
            out.running += 1;
            continue;
        }
        match list_packages(Some(c), by).and_then(|seen| hidden_from(c, &all, &seen, &overlays)) {
            Some(mut hidden) => {
                hidden.retain(|h| {
                    !*no_process.entry(*h).or_insert_with(|| {
                        all.iter()
                            .filter(|(_, u)| appid(**u) == *h)
                            .all(|(p, _)| dump(p, by).is_some_and(|d| has_no_code(&d)))
                    })
                });
                out.asked += 1;
                out.rows.insert(c, hidden);
            }
            None => out.failed += 1,
        }
    }
    Some(out)
}

/// Saves the answers and says what they came to. `locked`: the caller holds the pass lock,
/// so no reload has the hide list half built.
pub fn store(nm: &Nm, asked: &Asked, locked: bool) -> Option<String> {
    if asked.busy {
        return Some("another round is still asking the hide-listed apps, to be asked again".into());
    }
    let live = if locked { hide_list(nm) } else { None };
    let before = load();
    let rows = merge(before.clone(), asked, live.as_ref(), uptime());
    if rows != before {
        if let Err(e) = crate::statefile::write_atomic(SAVED, render(&rows, &crate::guard::boot_id())) {
            eprintln!("nomount ghost: could not save what is hidden from the hide-listed apps: {e}");
        }
    }
    let missed = live.map_or(0, |l| l.difference(&asked.callers).count());
    note(&rows, asked, missed, !before.is_empty())
}

/// lib.sh looks for `to be asked again`.
fn note(rows: &Rows, asked: &Asked, missed: usize, had: bool) -> Option<String> {
    let hidden: BTreeSet<&u32> = rows.values().flat_map(|r| &r.hidden).collect();
    if hidden.is_empty() && asked.failed == 0 && missed == 0 {
        return had.then(|| "nothing is hidden from a hide-listed app any more".to_string());
    }
    let mut s = format!(
        "asked {} hide-listed app(s) what is hidden from them: {} app(s), concealed too",
        asked.asked,
        hidden.len()
    );
    if asked.running > 0 {
        s.push_str(&format!("; {} running, asked next time", asked.running));
    }
    if asked.failed > 0 {
        s.push_str(&format!("; {} without a usable answer, the last one stays", asked.failed));
    }
    if missed > 0 {
        s.push_str(&format!("; {missed} put on the hide list meanwhile, to be asked again"));
    }
    let empty = rows.values().filter(|r| r.empty_since > 0).count();
    if empty > 0 {
        s.push_str(&format!("; {empty} now see(s) nothing hidden, to be asked again"));
    }
    Some(s)
}

/// Has checkwatch.sh ask, outside the filter the WebUI's commands run under.
pub fn request() {
    if std::path::Path::new(REQUEST).parent().is_some_and(|d| d.is_dir()) {
        let _ = std::fs::write(REQUEST, "1\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(rows: &[(&str, u32)]) -> Packages {
        rows.iter().map(|(p, u)| (p.to_string(), *u)).collect()
    }

    /// 20 plain apps, the asking one (10100), and three a module hides.
    fn everything() -> Packages {
        let mut all: Packages = (0..20).map(|i| (format!("plain.app{i}"), 10_200 + i)).collect();
        all.extend(list(&[
            ("android", 1000),
            ("asks.app", 10_100),
            ("hidden.one", 10_301),
            ("hidden.two", 10_302),
            ("hidden.theme", 10_303),
        ]));
        all
    }

    fn without(all: &Packages, gone: &[&str]) -> Packages {
        all.iter().filter(|(p, _)| !gone.contains(&p.as_str())).map(|(p, u)| (p.clone(), *u)).collect()
    }

    fn ids(v: &[u32]) -> BTreeSet<u32> {
        v.iter().copied().collect()
    }

    fn row(hidden: &[u32]) -> Row {
        Row { hidden: ids(hidden), empty_since: 0 }
    }

    fn asked(callers: &[u32], rows: &[(u32, &[u32])]) -> Asked {
        Asked {
            callers: ids(callers),
            installed: (10_000..20_000).collect(),
            rows: rows.iter().map(|(c, h)| (*c, ids(h))).collect(),
            asked: rows.len(),
            ..Asked::default()
        }
    }

    #[test]
    fn package_and_overlay_lists_are_read() {
        let p = packages_in("package:a.b uid:10001\nWARNING: linker\npackage:c.d uid:10002,1010002\npackage:no.uid\n");
        assert_eq!(p, list(&[("a.b", 10_001), ("c.d", 10_002)]));
        let o = overlays_in("com.android.systemui\n[x] theme.on\n[ ] theme.off\n--- theme.broken\n\n");
        assert_eq!(o.into_iter().collect::<Vec<_>>(), ["theme.broken", "theme.off", "theme.on"]);
    }

    #[test]
    fn only_an_app_android_shows_everything_is_asked() {
        let sees_every_package = |d: &str| super::sees_every_package(&format!("  Package [a.b] (1):\n{d}")).unwrap();
        let all = "      android.permission.QUERY_ALL_PACKAGES: granted=true\n";
        assert!(sees_every_package(all));
        assert!(!sees_every_package("      android.permission.QUERY_ALL_PACKAGES\n"), "requested only");
        assert!(!sees_every_package("      android.permission.INTERNET: granted=true\n"));
        assert_eq!(super::sees_every_package("Can't find service: package\n"), None, "no answer");
        let rom = format!("{all}      com.android.permission.GET_INSTALLED_APPS: granted=false, flags=[]\n");
        assert!(!sees_every_package(&rom), "the ROM keeps the list from it");
        assert!(sees_every_package(&rom.replace("false", "true")));
    }

    #[test]
    fn a_package_without_code_owns_no_process() {
        assert!(has_no_code("    pkgFlags=[ SYSTEM ALLOW_BACKUP ]\n    privatePkgFlags=[ X ]\n"));
        assert!(!has_no_code("    flags=[ SYSTEM HAS_CODE ALLOW_BACKUP ]\n"));
        assert!(!has_no_code("    pkgFlags=[ HAS_CODE ]\n    pkgFlags=[ SYSTEM ]\n"), "an update of it");
        assert!(!has_no_code("Unable to find package\n    privateFlags=[ X ]\n"), "no answer");
    }

    #[test]
    fn what_the_app_does_not_see_is_what_is_hidden() {
        let all = everything();
        let seen = without(&all, &["hidden.one", "hidden.two", "hidden.theme"]);
        let themes = ["hidden.theme".to_string()].into();
        assert_eq!(hidden_from(10_100, &all, &seen, &themes), Some(ids(&[10_301, 10_302])));
        assert_eq!(hidden_from(10_100, &all, &all, &themes), Some(ids(&[])), "nothing hidden");
    }

    #[test]
    fn system_and_partly_visible_uids_stay_out() {
        let mut all = everything();
        all.extend(list(&[("system.part", 1000), ("shell.part", 2000), ("shares.uid", 10_200)]));
        let seen = without(&all, &["android", "system.part", "shell.part", "shares.uid", "hidden.one"]);
        assert_eq!(hidden_from(10_100, &all, &seen, &BTreeSet::new()), Some(ids(&[10_301])));
    }

    #[test]
    fn an_implausible_answer_is_not_used() {
        let all = everything();
        let none = BTreeSet::new();
        assert_eq!(hidden_from(10_100, &all, &Packages::new(), &none), None, "empty");
        assert_eq!(hidden_from(10_100, &all, &list(&[("asks.app", 10_100)]), &none), None, "almost nothing");
        assert_eq!(hidden_from(10_100, &all, &without(&all, &["asks.app"]), &none), None, "not even itself");
        let mut more = all.clone();
        more.insert("root.does.not.see".into(), 10_400);
        assert_eq!(hidden_from(10_100, &all, &more, &none), None, "not a subset");
        assert_eq!(hidden_from(10_100, &Packages::new(), &all, &none), None, "root's own list failed");
    }

    fn two_answers() -> Rows {
        [(10_100, row(&[10_301, 10_302])), (10_101, row(&[10_303]))].into()
    }

    /// The hide list did not change while this round asked.
    fn merge(saved: Rows, asked: &Asked, now: u64) -> Rows {
        super::merge(saved, asked, Some(&asked.callers), now)
    }

    #[test]
    fn an_app_without_a_usable_answer_keeps_its_last_one() {
        let saved = two_answers();
        assert_eq!(merge(saved.clone(), &asked(&[10_100, 10_101], &[]), 500), saved);
    }

    #[test]
    fn a_real_answer_replaces_only_its_own_row() {
        let new = merge(two_answers(), &asked(&[10_100, 10_101], &[(10_100, &[10_302])]), 500);
        assert_eq!(new, [(10_100, row(&[10_302])), (10_101, row(&[10_303]))].into());
    }

    #[test]
    fn nothing_hidden_has_to_be_said_twice() {
        let nothing = asked(&[10_100, 10_101], &[(10_100, &[])]);
        let once = merge(two_answers(), &nothing, 500);
        assert_eq!(once[&10_100], Row { empty_since: 500, ..row(&[10_301, 10_302]) }, "HMA may not be up");
        assert_eq!(merge(once.clone(), &nothing, 500 + EMPTY_FOR - 1), once, "too soon to tell");
        let twice = merge(once.clone(), &nothing, 500 + EMPTY_FOR);
        assert_eq!(twice, [(10_101, row(&[10_303]))].into(), "HMA is off, or the app off its list");

        assert_eq!(merge(once.clone(), &asked(&[10_100, 10_101], &[]), 900), once, "a failure says nothing");
        let back = merge(once, &asked(&[10_100, 10_101], &[(10_100, &[10_301])]), 510);
        assert_eq!(back[&10_100], row(&[10_301]), "HMA came up after all");
        assert!(merge(Rows::new(), &nothing, 500).is_empty(), "nothing to keep");
    }

    #[test]
    fn an_app_that_can_no_longer_be_asked_loses_its_answer() {
        let left: Rows = [(10_101, row(&[10_303]))].into();
        assert_eq!(merge(two_answers(), &asked(&[10_101], &[]), 500), left, "off the hide list");
        assert!(merge(two_answers(), &asked(&[], &[]), 500).is_empty(), "both");
        let mut a = asked(&[10_100, 10_101], &[]);
        a.gone.insert(10_100);
        assert_eq!(merge(two_answers(), &a, 500), left, "uninstalled or without QUERY_ALL_PACKAGES");
    }

    #[test]
    fn the_hide_list_as_it_is_now_counts_not_the_one_the_round_started_with() {
        let both = ids(&[10_100, 10_101]);
        let old = asked(&[10_100], &[(10_100, &[10_302])]);
        let new = super::merge(two_answers(), &old, Some(&both), 500);
        assert_eq!(new[&10_101], row(&[10_303]), "one added meanwhile keeps its newer answer");
        assert_eq!(new[&10_100], row(&[10_302]));

        let none = Asked::default();
        assert_eq!(super::merge(two_answers(), &none, Some(&both), 500), two_answers(), "read during a reload");
        assert_eq!(super::merge(two_answers(), &none, None, 500), two_answers(), "not readable now");
        let off = super::merge(Rows::new(), &old, Some(&ids(&[10_101])), 500);
        assert!(off.is_empty(), "one taken off meanwhile is not saved again");
    }

    #[test]
    fn one_round_asks_at_a_time() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("turn").to_string_lossy().into_owned();
        let wait = Duration::from_millis(250);
        let first = take_turn(&p, wait).unwrap();
        assert!(first.is_some());
        assert!(take_turn(&p, wait).unwrap().is_none(), "the second gives up after its wait");
        drop(first);
        assert!(take_turn(&p, wait).unwrap().is_some());
        assert!(take_turn("/nonexistent/dir/turn", wait).is_err());

        let nm = Nm::at("/nonexistent/nm".into());
        let n = store(&nm, &Asked { busy: true, ..Asked::default() }, true).unwrap();
        assert!(n.contains("hide-listed app") && n.contains("to be asked again"), "{n}");
    }

    #[test]
    fn an_uninstalled_hidden_app_leaves_every_answer() {
        let mut a = asked(&[10_100, 10_101], &[]);
        a.installed.remove(&10_302);
        a.installed.remove(&10_303);
        assert_eq!(merge(two_answers(), &a, 500), [(10_100, row(&[10_301]))].into());
    }

    #[test]
    fn an_app_off_the_hide_list_counts_no_more_before_the_next_question() {
        assert_eq!(hidden_for(two_answers(), &[10_100, 10_101]), ids(&[10_301, 10_302, 10_303]));
        assert_eq!(hidden_for(two_answers(), &[10_101, 10_102]), ids(&[10_303]));
        assert!(hidden_for(two_answers(), &[]).is_empty());
    }

    #[test]
    fn every_app_comes_first_at_some_point() {
        let callers = ids(&[10_100, 10_101, 10_102]);
        assert_eq!(in_turn(&callers, 7), [10_101, 10_102, 10_100]);
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("turn").to_string_lossy().into_owned();
        let first: Vec<u32> = (0..4)
            .map(|_| next_round(&mut take_turn(&p, Duration::ZERO).unwrap().unwrap()))
            .map(|round| in_turn(&callers, round)[0])
            .collect();
        assert_eq!(first, [10_100, 10_101, 10_102, 10_100], "however long the rounds are apart");
        std::fs::write(&p, "torn").unwrap();
        assert_eq!(next_round(&mut take_turn(&p, Duration::ZERO).unwrap().unwrap()), 0);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "1");
        assert!(in_turn(&BTreeSet::new(), 7).is_empty());
    }

    #[test]
    fn saved_answers_are_for_one_boot() {
        let rows: Rows = [(10_100, row(&[10_301, 10_302])), (10_101, Row { empty_since: 77, ..row(&[10_303]) })].into();
        let raw = render(&rows, "boot-a");
        assert_eq!(parse_saved(&raw, "boot-a"), rows);
        assert!(parse_saved(&raw, "boot-b").is_empty(), "another boot");
        assert!(parse_saved(&render(&rows, ""), "").is_empty(), "boot id unreadable");
        assert!(parse_saved("", "boot-a").is_empty());
        assert!(parse_saved("10100 0 10301\n", "boot-a").is_empty());
    }

    #[test]
    fn the_note_counts_and_names_nobody() {
        let rows: Rows = [(10_100, row(&[10_301, 10_302])), (10_101, Row { empty_since: 5, ..row(&[10_302]) })].into();
        let mut a = asked(&[10_100, 10_101], &[(10_100, &[10_301, 10_302])]);
        (a.running, a.failed) = (1, 2);
        let n = note(&rows, &a, 0, true).unwrap();
        assert!(n.contains("asked 1 hide-listed app(s)") && n.contains(": 2 app(s)"), "{n}");
        assert!(n.contains("1 running") && n.contains("2 without a usable answer"), "{n}");
        assert!(n.contains("1 now see(s) nothing hidden, to be asked again"), "{n}");
        assert!(!n.contains("103") && !n.contains("101"), "no uid in the log: {n}");
        let nothing = asked(&[10_100], &[(10_100, &[])]);
        assert_eq!(note(&Rows::new(), &nothing, 0, false), None, "no HMA, no line");
        assert!(note(&Rows::new(), &nothing, 0, true).unwrap().contains("any more"));
        assert!(note(&Rows::new(), &nothing, 1, false).unwrap().contains("1 put on the hide list meanwhile, to be"));
    }
}
