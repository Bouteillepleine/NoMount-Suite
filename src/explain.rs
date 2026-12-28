//! `nomount explain <path>`: why one path is, or is not, served, from every source the
//! Suite has, without changing anything.

use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::json::J;
use crate::mount::{PlanEntry, PlanKind};

struct Facts {
    path: PathBuf,
    plan: Option<(String, &'static str, PathBuf)>,
    refused: Vec<(String, &'static str)>,
    losers: Vec<String>,
    // None: the engine could not be read.
    live: Option<Vec<String>>,
    // Live whiteouts on an ancestor, each with its own scope.
    under_whiteout: Vec<crate::nm::LiveRule>,
    // A recorded my_* bind on the path or a parent, as the source it serves here.
    // Err: binds.list could not be read.
    bound_from: Result<Option<PathBuf>, String>,
    durable_whiteout: bool,
    absorbed_from: Option<PathBuf>,
    boot_only: bool,
    app: Option<AppView>,
    // The path asked for, when `path` is what it resolves to.
    asked: Option<PathBuf>,
    // Modules that ship the path and are not served, with why.
    unserved: Vec<(String, &'static str)>,
    // Why the guard parked the Suite, when it did.
    parked: Option<String>,
}

struct AppView {
    name: String,
    // Err: the package could not be looked up, which is not the same as not installed.
    uid: Result<Option<u32>, String>,
    // None: the engine's hide list could not be read.
    hidden: Option<bool>,
    // On the saved hide list.
    saved: bool,
    paused: bool,
    // The live rules at this path. None: the engine could not be read.
    rules: Option<Vec<crate::nm::LiveRule>>,
}

fn kind_word(k: &PlanKind) -> &'static str {
    match k {
        PlanKind::Inject => "inject",
        PlanKind::Whiteout => "whiteout",
        PlanKind::Bind => "bind",
    }
}

/// Rules name the real path, so /etc/x is explained as /system/etc/x.
fn real_path(path: &Path) -> Option<PathBuf> {
    let real = std::fs::canonicalize(path.parent()?).ok()?.join(path.file_name()?);
    (real != path).then_some(real)
}

/// Modules under `root` that ship `path` and that no pass serves.
fn unserved_owners(
    root: &Path,
    path: &Path,
    listed: &std::collections::HashSet<String>,
) -> Vec<(String, &'static str)> {
    let Ok(rel) = path.strip_prefix("/") else { return Vec::new() };
    let mut out: Vec<(String, &'static str)> = std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let e = e.ok()?;
            let id = e.file_name().into_string().ok()?;
            let dir = e.path();
            let why = if dir.join("remove").exists() {
                "it is being removed"
            } else if dir.join("disable").exists() {
                "the module is disabled"
            } else if dir.join("skip_mount").exists() {
                "the module has a skip_mount file"
            } else if listed.contains(&id) {
                "it is on the module skip list"
            } else {
                return None;
            };
            let ships = [dir.join(rel), dir.join("system").join(rel)]
                .iter()
                .any(|p| std::fs::symlink_metadata(p).is_ok());
            ships.then_some((id, why))
        })
        .collect();
    out.sort();
    out
}

fn gather(asked: &Path, as_pkg: Option<&str>) -> Result<Facts> {
    let (plan, _skipped, refused) = crate::mount::collect_plan()?;
    let (plan, collisions) = crate::mount::served_plan(plan);
    let real = if plan.iter().any(|e| e.target == asked) { None } else { real_path(asked) };
    let path = real.as_deref().unwrap_or(asked);
    let planned = plan
        .iter()
        .find(|e: &&PlanEntry| e.target == path)
        .map(|e| (e.module.clone(), kind_word(&e.kind), e.source.clone()));
    let refused = refused
        .iter()
        .filter(|r| r.target == path)
        .map(|r| (r.module.clone(), r.why))
        .collect();
    let losers = collisions
        .iter()
        .find(|c| c.target == path)
        .map(|c| c.losers.clone())
        .unwrap_or_default();

    let nm = crate::nm::Nm::new();
    let rules = nm.list_retry().ok().map(|l| crate::nm::parse_list(&l));
    let live = rules.as_ref().map(|rs| {
        rs.iter()
            .filter(|r| r.target == path)
            .map(|r| {
                let what = match (r.kind, &r.source) {
                    (crate::nm::LiveKind::Whiteout, _) => "hidden (whiteout)".to_string(),
                    (crate::nm::LiveKind::VirtualDir, _) => "a directory the engine made".to_string(),
                    (_, Some(s)) => format!("served from {}", s.display()),
                    (_, None) => "served".to_string(),
                };
                let mut scope = String::new();
                if r.uid_end != 0 {
                    scope.push_str(&format!(", only to uids {}-{}", r.uid, r.uid_end));
                } else if r.uid != 0 {
                    scope.push_str(&format!(", only to appid {}", r.uid % crate::blocklist::PER_USER_RANGE));
                }
                if !r.deny.is_empty() {
                    let d: Vec<String> = r.deny.iter().map(u32::to_string).collect();
                    scope.push_str(&format!(", not to appids {}", d.join(",")));
                }
                format!("{what}{scope}")
            })
            .collect()
    });
    let under_whiteout: Vec<crate::nm::LiveRule> = rules
        .as_ref()
        .map(|rs| {
            rs.iter()
                .filter(|r| r.kind == crate::nm::LiveKind::Whiteout && r.target != path)
                .filter(|r| path.starts_with(&r.target))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let bound_from = crate::bind::tracked_result()
        .map(|b| bound_source(&b, path))
        .map_err(|e| e.to_string());
    let durable_whiteout = crate::whiteout::read()
        .unwrap_or_default()
        .iter()
        .any(|w| Path::new(w) == path);
    let absorbed_from = crate::absorb::read_absorbed_pairs()
        .unwrap_or_default()
        .into_iter()
        .find(|(t, _)| t == path)
        .map(|(_, s)| s);

    let app = as_pkg.map(|pkg| {
        let uid = match crate::blocklist::resolve(pkg) {
            Ok(crate::blocklist::Resolved::Uid(u)) => Ok(Some(u)),
            Ok(crate::blocklist::Resolved::NotInstalled) => Ok(None),
            Err(e) => Err(format!("{e:#}")),
        };
        let hidden = uid.as_ref().ok().copied().flatten().and_then(|u| {
            nm.uid_list_live().ok().map(|live| {
                live.iter().any(|l| crate::blocklist::appid(*l) == crate::blocklist::appid(u))
            })
        });
        let rules = rules
            .as_ref()
            .map(|rs| rs.iter().filter(|r| r.target == path).cloned().collect());
        let saved = crate::blocklist::read_for_report().is_ok_and(|v| {
            v.iter().any(|e| {
                e == pkg
                    || matches!((crate::blocklist::resolve(e), &uid),
                        (Ok(crate::blocklist::Resolved::Uid(a)), Ok(Some(u))) if a == crate::blocklist::appid(*u))
            })
        });
        let paused = uid.as_ref().ok().copied().flatten().is_some_and(|u| {
            crate::blocklist::paused().contains(&crate::blocklist::appid(u))
        });
        AppView { name: pkg.to_string(), uid, hidden, saved, paused, rules }
    });

    Ok(Facts {
        path: path.to_path_buf(),
        plan: planned,
        refused,
        losers,
        live,
        under_whiteout,
        bound_from,
        durable_whiteout,
        absorbed_from,
        boot_only: crate::mount::deferred_to_boot(path),
        app,
        asked: real.is_some().then(|| asked.to_path_buf()),
        unserved: unserved_owners(
            Path::new("/data/adb/modules"),
            path,
            &crate::mount::load_blocklist(),
        ),
        parked: crate::mount::guard_tripped()
            .then(crate::guard::why_parked),
    })
}

fn lines(f: &Facts) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    if let Some(why) = &f.parked {
        out.push(("parked", format!("nothing is served: {why}")));
    }
    if let Some(a) = &f.asked {
        out.push(("path", format!("{} is {}", a.display(), f.path.display())));
    }
    out.push((
        "plan",
        match &f.plan {
            Some((m, k, _)) if *k == "whiteout" => format!("hidden by module {m}"),
            Some((m, k, s)) => format!("{k} from {} (module {m})", s.display()),
            None if !f.refused.is_empty() => "refused".to_string(),
            None if !f.unserved.is_empty() => "no active module ships it".to_string(),
            None => "no module ships it".to_string(),
        },
    ));
    for (m, why) in &f.unserved {
        out.push(("not served", format!("module {m} ships it, but {why}")));
    }
    for (m, why) in &f.refused {
        out.push(("refused", format!("{m}: {why}")));
    }
    if !f.losers.is_empty() {
        out.push(("contested", format!("also claimed by {}, not served from them", f.losers.join(", "))));
    }
    out.push((
        "live",
        match &f.live {
            None => "unknown - the engine could not be read".to_string(),
            Some(v) if v.is_empty() && matches!(f.bound_from, Ok(None)) && f.under_whiteout.is_empty() => {
                "not in the engine's rule table: apps see stock".to_string()
            }
            Some(v) if v.is_empty() => "not in the engine's rule table".to_string(),
            Some(v) => v.join("; "),
        },
    ));
    let plain = f.under_whiteout.iter().find(|w| w.uid == 0 && !w.scoped);
    if let Some(w) = plain.or(f.under_whiteout.first()) {
        let some = if plain.is_none() { " from the apps its rule covers" } else { "" };
        out.push(("inside", format!("{} is hidden{some}, so this is too", w.target.display())));
    }
    match &f.bound_from {
        Ok(Some(s)) => out.push(("bound", format!("a my_* bind serves {} here", s.display()))),
        Err(e) => out.push(("bound", format!("unknown - binds.list could not be read: {e}"))),
        Ok(None) => {}
    }
    if f.durable_whiteout {
        out.push(("hidden path", "on your Hidden paths list (whiteouts.txt)".to_string()));
    }
    if let Some(s) = &f.absorbed_from {
        out.push(("absorbed", format!("a mount another module made, re-served from {}", s.display())));
    }
    if f.boot_only {
        out.push(("boot only", "a my_* path: rules here change only at boot".to_string()));
    }
    if let Some(a) = &f.app {
        out.push(("app", app_line(a, &f.under_whiteout, &f.bound_from)));
    }
    out
}

/// What this app is served at the path, from the rule that applies to it: its scope and
/// exclusions, whether it is public, and whether the app is on the hide list. Hide-list
/// membership alone said "stock" for a public rule and "what is live" for an excluded app.
fn app_line(
    a: &AppView,
    under: &[crate::nm::LiveRule],
    bound: &Result<Option<PathBuf>, String>,
) -> String {
    use crate::nm::LiveKind;
    let n = &a.name;
    let u = match &a.uid {
        Err(e) => return format!("{n} could not be looked up: {e}"),
        Ok(None) => return format!("{n} is not installed"),
        Ok(Some(u)) => *u,
    };
    let (Some(hidden), Some(rules)) = (a.hidden, &a.rules) else {
        return format!("{n} (uid {u}): the engine's rules or hide list could not be read");
    };
    let who = match (hidden, a.saved) {
        (true, _) => "is on the hide list",
        (false, _) if a.paused => "is shown until the next reboot",
        (false, true) => "is on your hide list but not applied (run `nomount uid apply`)",
        (false, false) => "is not hidden",
    };
    let rules: Vec<&crate::nm::LiveRule> =
        rules.iter().filter(|r| r.kind != LiveKind::VirtualDir).collect();
    let Some(r) = rules.iter().find(|r| r.serves(u)) else {
        if !rules.is_empty() {
            return format!("{n} (uid {u}) is outside the rule's scope: it sees the stock file");
        }
        // An ancestor whiteout hides this too, but only from the apps its own rule covers.
        if let Some(w) = under.iter().find(|w| w.serves(u) && (!hidden || w.public)) {
            return format!("{n} (uid {u}) {who}: {} is hidden, so this is too", w.target.display());
        }
        return match bound {
            Ok(Some(s)) => format!(
                "{n} (uid {u}) {who}: a my_* bind serves {} here, unless KernelSU unmounts \
                 modules for this app",
                s.display()
            ),
            Err(_) => format!(
                "{n} (uid {u}) {who}: no engine rule here, and whether a my_* bind serves it \
                 is unknown"
            ),
            Ok(None) => {
                format!("{n} (uid {u}) {who}: nothing is served here, it sees the stock file")
            }
        };
    };
    match r.kind {
        LiveKind::Whiteout if !hidden || r.public => {
            format!("{n} (uid {u}) {who}: the path is hidden from it")
        }
        _ if hidden && !r.public => format!(
            "{n} (uid {u}) is on the hide list: it sees the stock file, or no file where the ROM \
             has none"
        ),
        _ => {
            let from = r.source.as_ref().map(|s| s.display().to_string());
            let public = if hidden { ", but the rule is public" } else { "" };
            format!(
                "{n} (uid {u}) {who}{public}: it sees {}",
                from.as_deref().unwrap_or("what is live")
            )
        }
    }
}

/// The source a recorded bind serves at `path`: the deepest bind on it or on a parent.
fn bound_source(binds: &[(PathBuf, PathBuf)], path: &Path) -> Option<PathBuf> {
    binds
        .iter()
        .filter(|(t, _)| path.starts_with(t))
        .max_by_key(|(t, _)| t.as_os_str().len())
        .map(|(t, s)| match path.strip_prefix(t) {
            Ok(rel) if !rel.as_os_str().is_empty() => s.join(rel),
            _ => s.clone(),
        })
}

pub fn run(path: &str, as_pkg: Option<&str>, json: bool) -> Result<()> {
    if !path.starts_with('/') {
        bail!("give an absolute path, e.g. /system/etc/hosts");
    }
    let trimmed = path.trim_end_matches('/');
    let p = Path::new(if trimmed.is_empty() { "/" } else { trimmed });
    let f = gather(p, as_pkg)?;
    let ls = lines(&f);
    if json {
        let doc = J::Obj(vec![
            ("path", J::s(f.path.display().to_string())),
            ("lines", J::Arr(ls.into_iter().map(|(k, v)| J::Obj(vec![("key", J::s(k)), ("text", J::s(v))])).collect())),
        ]);
        println!("{}", doc.render());
    } else {
        println!("{}", f.path.display());
        for (k, v) in ls {
            println!("  {k:12} {v}");
        }
    }
    Ok(())
}

/// What `nomount why` can say about one app. None is "not measured", never "no".
#[derive(Default)]
struct Why {
    package: String,
    installed: Option<bool>,
    uid: Option<u32>,
    on_list: Option<bool>,
    hidden: Option<bool>,
    paused: bool,
    running: Option<bool>,
    started_before_hiding: Option<bool>,
    // Module mounts in the app's own mount table: how many, and the first few paths.
    mounts: Option<(usize, Vec<PathBuf>)>,
    // Whether the manager unmounts modules for this app.
    manager_umount: Option<bool>,
    public_files: Option<usize>,
    engine_ok: bool,
}

impl Why {
    fn json(&self) -> J {
        let b = |v: Option<bool>| v.map_or(J::Null, J::Bool);
        let n = |v: Option<usize>| v.map_or(J::Null, |v| J::Num(v as i64));
        let sample = self.mounts.iter().flat_map(|m| &m.1).map(|p| J::s(p.display().to_string()));
        J::Obj(vec![
            ("package", J::s(&self.package)),
            ("installed", b(self.installed)),
            ("uid", n(self.uid.map(|u| u as usize))),
            ("on_list", b(self.on_list)),
            ("hidden", b(self.hidden)),
            ("paused", J::Bool(self.paused)),
            ("running", b(self.running)),
            ("started_before_hiding", b(self.started_before_hiding)),
            ("mounts_seen", n(self.mounts.as_ref().map(|m| m.0))),
            ("mount_sample", J::Arr(sample.collect())),
            ("manager_umount", J::os(self.manager_umount.map(|on| if on { "on" } else { "off" }))),
            ("public_files", n(self.public_files)),
            ("engine_ok", J::Bool(self.engine_ok)),
        ])
    }

    fn text(&self) -> String {
        let yes = |v: Option<bool>| match v {
            Some(true) => "yes".to_string(),
            Some(false) => "no".to_string(),
            None => "not measured".to_string(),
        };
        let count = |v: Option<usize>| v.map_or("not measured".to_string(), |v| v.to_string());
        let uid = self.uid.map(|u| format!(" (uid {u})")).unwrap_or_default();
        let paths: Vec<String> =
            self.mounts.iter().flat_map(|m| &m.1).map(|p| p.display().to_string()).collect();
        let more = if paths.is_empty() { String::new() } else { format!(": {}", paths.join(", ")) };
        let rows = [
            ("installed", yes(self.installed) + &uid),
            ("on the hide list", yes(self.on_list)),
            ("hidden now", yes(self.hidden)),
            ("shown until the next reboot", yes(Some(self.paused))),
            ("running", yes(self.running)),
            ("running since before it was hidden", yes(self.started_before_hiding)),
            ("module mounts it sees", count(self.mounts.as_ref().map(|m| m.0)) + &more),
            ("manager unmounts modules for it", yes(self.manager_umount)),
            ("files kept visible to hidden apps", count(self.public_files)),
            ("engine answers", yes(Some(self.engine_ok))),
        ];
        let mut s = format!("{}\n", self.package);
        for (k, v) in rows {
            s.push_str(&format!("  {k:36}{v}\n"));
        }
        s + "Not covered here: the root manager's own app, Zygisk, system properties and Play \
             Integrity.\n"
    }
}

/// Seconds since boot at which a process started, from /proc/<pid>/stat.
fn started_at(stat: &str, ticks: f64) -> Option<f64> {
    // The name can hold spaces and brackets, so count from the last one. starttime is field 22.
    let t: f64 = stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()?;
    Some(t / ticks)
}

struct Proc {
    pid: String,
    uid: u32,
    main: bool,
    started: Option<f64>,
}

/// Every process of the app, in any user profile. None when /proc cannot be listed.
fn processes_of(appid: u32, package: &str) -> Option<Vec<Proc>> {
    use std::os::unix::fs::MetadataExt;
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    let mut out: Vec<Proc> = std::fs::read_dir("/proc")
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|e| {
            let pid = e.file_name().into_string().ok()?;
            pid.bytes().all(|b| b.is_ascii_digit()).then_some(())?;
            let uid = e.metadata().ok()?.uid();
            (crate::blocklist::appid(uid) == appid).then_some(())?;
            let read = |f: &str| std::fs::read_to_string(e.path().join(f)).unwrap_or_default();
            Some(Proc {
                uid,
                main: read("cmdline").split('\0').next() == Some(package),
                started: started_at(&read("stat"), ticks),
                pid,
            })
        })
        .collect();
    out.sort_by_key(|p| !p.main);
    Some(out)
}

/// The process to look into for each user's copy of the app: the main one when it runs.
fn one_per_copy(procs: &[Proc]) -> Vec<&Proc> {
    let mut seen = std::collections::HashSet::new();
    procs.iter().filter(|p| seen.insert(p.uid)).collect()
}

/// How many module mounts one copy of the app sees, and some of them. None when not read.
type Seen = Option<(usize, Vec<PathBuf>)>;

/// The copy that sees the most mounts. None when none is known to see any and one was not read.
fn worst(seen: Vec<Seen>) -> Seen {
    let unread = seen.iter().any(Option::is_none);
    seen.into_iter().flatten().max_by_key(|m| m.0).filter(|m| m.0 > 0 || !unread)
}

/// The copy whose setting matters: the one that sees the most mounts, if any sees one.
fn copy_with_mounts(seen: &[(u32, Seen)]) -> Option<u32> {
    let counted = seen.iter().filter_map(|(uid, m)| Some((*uid, m.as_ref()?.0)));
    counted.filter(|c| c.1 > 0).max_by_key(|c| c.1).map(|c| c.0)
}

/// Whether the manager unmounts for an app: its own setting, then the switch for all apps.
fn umounts(app: Option<bool>, switch: impl FnOnce() -> Option<bool>) -> Option<bool> {
    if app? { switch() } else { Some(false) }
}

/// Files any of these copies of the app is served even while it is hidden.
fn public_files(rules: &[crate::nm::LiveRule], copies: &[u32]) -> usize {
    let inject = crate::nm::LiveKind::Inject;
    let kept = rules.iter().filter(|r| r.public && r.kind == inject && copies.iter().any(|u| r.serves(*u)));
    kept.map(|r| &r.target).collect::<std::collections::HashSet<_>>().len()
}

/// Loop devices that read a ROM file, as OxygenOS does for /system_ext/opex. Root only.
fn rom_loops(
    rows: &[crate::absorb::MountRow],
    backing: impl Fn(&str) -> Option<String>,
) -> std::collections::HashSet<String> {
    use crate::absorb::{is_loop_dev, on_rom_path_seen};
    rows.iter()
        .filter(|r| is_loop_dev(&r.dev) && backing(&r.dev).is_some_and(|f| on_rom_path_seen(&f)))
        .map(|r| r.dev.clone())
        .collect()
}

/// Mounts of module files in a mount table, as (mount id, path).
fn module_mounts(
    rows: &[crate::absorb::MountRow],
    rom_loops: &std::collections::HashSet<String>,
) -> Vec<(u32, PathBuf)> {
    use crate::absorb::{is_loop_dev, on_rom_path_seen};
    let roots = crate::absorb::fs_roots(rows);
    let from_a_module = |r: &&crate::absorb::MountRow| {
        crate::absorb::source_of(r, &roots).is_some_and(|s| s.starts_with("/data/adb"))
            || (is_loop_dev(&r.dev)
                && !rom_loops.contains(&r.dev)
                && on_rom_path_seen(&r.target.to_string_lossy()))
    };
    rows.iter()
        .filter(from_a_module)
        .chain(crate::absorb::foreign_overlays(rows).into_iter().map(|(r, _)| r))
        .filter_map(|r| Some((r.id.parse().ok()?, r.target.clone())))
        .collect()
}

/// The module mounts a process finds in its own table. The kernel can leave records out for a
/// hidden app, so it is read as that app. Where that is not possible, root's reading counts
/// only when nothing can have been left out.
fn mounts_seen(p: &Proc, may_filter: impl Fn() -> bool) -> Option<(usize, Vec<PathBuf>)> {
    use std::io::Read;
    let open = || std::fs::File::open(format!("/proc/{}/mountinfo", p.pid)).ok();
    let read = |mut f: std::fs::File| {
        let mut b = Vec::new();
        f.read_to_end(&mut b).ok()?;
        Some(crate::absorb::parse_mountinfo_bytes(&b))
    };
    let rows = read(open()?)?;
    let loops = rom_loops(&rows, |dev| {
        std::fs::read_to_string(format!("/sys/dev/block/{dev}/loop/backing_file")).ok()
    });
    let all = module_mounts(&rows, &loops);
    let sample = |ids: &[u32]| -> Vec<PathBuf> {
        ids.iter().filter_map(|id| all.iter().find(|(i, _)| i == id)).map(|(_, t)| t.clone()).collect()
    };
    if all.is_empty() {
        return Some((0, Vec::new()));
    }
    let table = open()?;
    let seen = crate::audit::probe_as_uid(p.uid, move || match read(table) {
        Some(rows) => {
            let v = module_mounts(&rows, &loops);
            let id = |i: usize| v.get(i).map_or(0, |m| m.0);
            [1, v.len() as u32, id(0), id(1), id(2)]
        }
        None => [0; 5],
    });
    match seen {
        Ok([1, n, a, b, c]) => Some((n as usize, sample(&[a, b, c]))),
        _ if may_filter() => None,
        _ => {
            let ids: Vec<u32> = all.iter().take(3).map(|m| m.0).collect();
            Some((all.len(), sample(&ids)))
        }
    }
}

/// On the saved hide list by name, uid or pattern, or through the followed DenyList.
fn on_hide_list(id: u32, installed: &[(String, u32)]) -> Option<bool> {
    use crate::blocklist::{appid, expand, follow_ksu_denylist, ksu_denylist, read_for_report};
    let covers = |v: Vec<(String, u32)>| v.iter().any(|(_, u)| appid(*u) == id);
    let saved = read_for_report().ok()?;
    if saved.iter().any(|e| expand(e, installed).is_ok_and(covers)) {
        return Some(true);
    }
    match follow_ksu_denylist() {
        Some(false) => Some(false),
        Some(true) => ksu_denylist(installed).map(covers),
        None => None,
    }
}

fn gather_why(package: &str) -> Why {
    use crate::blocklist::{appid, hidden_since, ksu_umounts_app, paused};
    let nm = crate::nm::Nm::new();
    let mut w = Why { package: package.into(), engine_ok: nm.version().is_ok(), ..Why::default() };
    let rules = nm.list_retry().ok().map(|l| crate::nm::parse_list(&l));
    let Some(installed) = crate::blocklist::installed_packages() else { return w };
    let id = installed.iter().find(|(p, _)| p == package).map(|(_, u)| appid(*u));
    w.installed = Some(id.is_some());
    w.uid = id;
    let Some(id) = id else { return w };
    let copies: Vec<u32> = crate::ghost::device_user_ids()
        .iter()
        .map(|user| user * crate::blocklist::PER_USER_RANGE + id)
        .collect();
    w.public_files = rules.map(|rs| public_files(&rs, &copies));
    w.on_list = on_hide_list(id, &installed);
    w.hidden = nm.uid_list_live().ok().map(|l| l.iter().any(|u| appid(*u) == id));
    w.paused = paused().contains(&id);
    w.manager_umount = umounts(ksu_umounts_app(id), crate::manager::kernel_umount_enabled);
    let Some(procs) = processes_of(id, package) else { return w };
    w.running = Some(!procs.is_empty());
    if procs.is_empty() {
        return w;
    }
    if w.hidden == Some(true) {
        w.started_before_hiding = hidden_since(id).and_then(|since| {
            let starts: Option<Vec<f64>> = procs.iter().map(|p| p.started).collect();
            Some(starts?.iter().any(|t| *t < since))
        });
    }
    let hidden = w.hidden;
    let may_filter = || hidden != Some(false) && nm.ghost_present() != Some(false);
    let seen: Vec<_> = one_per_copy(&procs).into_iter().map(|p| (p.uid, mounts_seen(p, may_filter))).collect();
    if let Some(uid) = copy_with_mounts(&seen) {
        w.manager_umount = umounts(crate::ksu::uid_should_umount(uid), crate::manager::kernel_umount_enabled);
    }
    w.mounts = worst(seen.into_iter().map(|s| s.1).collect());
    w
}

/// Facts about one app, for a user who asks why it still finds root. Never a verdict: most of
/// what an app can look at is outside the Suite.
pub fn run_why(package: &str, json: bool) -> Result<()> {
    let package = package.trim();
    let ok = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_');
    if package.is_empty() || !package.chars().all(ok) {
        bail!("give a package name, e.g. com.example.app");
    }
    let w = gather_why(package);
    if json {
        println!("{}", w.json().render());
    } else {
        print!("{}", w.text());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_not_measured_is_null_never_no() {
        let w = Why { package: "com.bank".into(), installed: Some(true), uid: Some(10123), ..Why::default() };
        assert_eq!(
            w.json().render(),
            "{\"package\":\"com.bank\",\"installed\":true,\"uid\":10123,\"on_list\":null,\
             \"hidden\":null,\"paused\":false,\"running\":null,\"started_before_hiding\":null,\
             \"mounts_seen\":null,\"mount_sample\":[],\"manager_umount\":null,\
             \"public_files\":null,\"engine_ok\":false}"
        );
        let full = Why {
            mounts: Some((4, vec!["/my_product/a".into()])),
            manager_umount: Some(false),
            ..w
        };
        let j = full.json().render();
        assert!(j.contains(r#""mounts_seen":4,"mount_sample":["/my_product/a"],"manager_umount":"off""#), "{j}");
        let t = full.text();
        assert!(t.contains("not measured") && t.contains("4: /my_product/a"), "{t}");
        assert!(t.contains("Not covered here"), "{t}");
    }

    #[test]
    fn a_start_time_is_read_past_a_name_with_brackets_and_spaces() {
        let tail = "S 1 1 0 0 -1 4 1 0 0 0 1 2 0 0 20 0 9 0 54321 100 200";
        for name in ["(com.bank)", "(a) b (c))"] {
            assert_eq!(started_at(&format!("77 {name} {tail}"), 100.0), Some(543.21), "{name}");
        }
        assert_eq!(started_at("77 (x) S 1", 100.0), None);
    }

    #[test]
    fn module_mounts_in_an_apps_table_are_found_by_their_source() {
        let mi = "20 1 254:86 / /data rw - f2fs /dev/block/dm-86 rw\n\
                  31 1 254:5 / /my_product ro - erofs /dev/block/dm-5 ro\n\
                  40 31 254:86 /adb/modules/m/my_product/a /my_product/a rw - f2fs /dev/block/dm-86 rw\n\
                  41 31 254:86 /user/0/com.bank /data/data/com.bank rw - f2fs /dev/block/dm-86 rw\n";
        let v = module_mounts(&crate::absorb::parse_mountinfo(mi), &Default::default());
        assert_eq!(v, [(40, PathBuf::from("/my_product/a"))]);
    }

    #[test]
    fn an_image_mounted_over_the_rom_counts_unless_the_rom_ships_it() {
        let head = "20 1 254:86 / /data rw - f2fs /dev/block/dm-86 rw\n\
                    30 1 254:2 / /system ro - erofs /dev/block/dm-2 ro\n";
        let ids = |l: &str| {
            let rows = crate::absorb::parse_mountinfo(&format!("{head}{l}"));
            let loops = rom_loops(&rows, |dev| match dev {
                "7:5" => Some("/data/adb/m.img".into()),
                "7:9" => Some("/system_ext/opex/a.opex".into()),
                _ => None,
            });
            module_mounts(&rows, &loops).iter().map(|m| m.0).collect::<Vec<_>>()
        };
        let from = "39 1 7:5 / /mnt/x rw - ext4 /dev/block/loop5 rw\n";
        assert_eq!(ids("40 30 7:5 / /system/etc ro - ext4 /dev/block/loop5 ro\n"), [40]);
        assert_eq!(ids(&format!("{from}40 30 7:5 /etc/hosts /system/etc/hosts rw - ext4 /dev/block/loop5 rw\n")), [40]);
        assert_eq!(ids("40 30 7:5 /etc/hosts /system/etc/hosts rw - ext4 /dev/block/loop5 rw\n"), [40], "the image is not in the app's table");
        assert_eq!(ids("40 30 7:6 / /system/etc ro - ext4 /dev/block/loop6 ro\n"), [40], "what the loop reads is unknown");
        let under_adb = from.replace("/mnt/x", "/data/adb/metamodule/mnt");
        assert_eq!(ids(&format!("{under_adb}40 30 7:5 /m/hosts /system/etc/hosts rw - ext4 /dev/block/loop5 rw\n")), [40], "once");
        assert!(ids("40 30 7:9 / /system_ext/app/a ro - erofs /dev/block/loop9 ro\n").is_empty(), "OxygenOS's own");
        assert!(ids(from).is_empty(), "not over the ROM");
    }

    #[test]
    fn a_public_file_the_app_is_left_out_of_does_not_count() {
        let a = "/data/adb/modules/m/product/overlay";
        let rules = crate::nm::parse_list(&format!(
            "/product/overlay/A.apk -> {a}/A.apk (public) [SCOPE: 0-4294967295] [DENY: 10123]\n\
             /product/overlay/B.apk -> {a}/B.apk (public)\n\
             /product/overlay/C.apk -> {a}/C.apk (public) [UID: 1010123] [SCOPE: 1010123-1010123]\n\
             /system/etc/hosts -> /data/adb/modules/m/system/etc/hosts\n"
        ));
        assert_eq!((public_files(&rules, &[10123]), public_files(&rules, &[10456])), (1, 2));
        assert_eq!(public_files(&rules, &[10123, 1010123]), 2, "the clone gets one more");
    }

    #[test]
    fn an_unread_umount_switch_is_not_measured() {
        assert_eq!(umounts(Some(true), || None), None);
        assert_eq!(umounts(Some(true), || Some(true)), Some(true));
        assert_eq!(umounts(Some(true), || Some(false)), Some(false));
        assert_eq!(umounts(Some(false), || None), Some(false), "off for this app either way");
        assert_eq!(umounts(None, || Some(true)), None);
    }

    #[test]
    fn every_users_copy_of_the_app_is_looked_at() {
        let p = |pid: &str, uid, main| Proc { pid: pid.into(), uid, main, started: None };
        // As processes_of sorts them: main processes first.
        let procs = [p("5", 10123, true), p("9", 1_010_123, true), p("6", 10123, false), p("4", 99_910_123, false)];
        let pids: Vec<&str> = one_per_copy(&procs).iter().map(|p| p.pid.as_str()).collect();
        assert_eq!(pids, ["5", "9", "4"]);

        let two = || Some((2, vec![PathBuf::from("/system/a")]));
        let none = || Some((0, Vec::new()));
        assert_eq!(worst(vec![none(), two()]), two(), "a clone still sees them");
        assert_eq!(worst(vec![None, two()]), two());
        assert_eq!(worst(vec![none(), None]), None, "0 is not known for both");
        assert_eq!(copy_with_mounts(&[(10123, none()), (1010123, two())]), Some(1010123), "its own setting counts");
        assert_eq!(copy_with_mounts(&[(10123, none()), (1010123, None)]), None);
        assert_eq!(worst(vec![none(), none()]), none());
    }

    fn facts() -> Facts {
        Facts {
            path: PathBuf::from("/system/etc/x"),
            plan: None,
            refused: Vec::new(),
            losers: Vec::new(),
            live: Some(Vec::new()),
            under_whiteout: Vec::new(),
            bound_from: Ok(None),
            durable_whiteout: false,
            absorbed_from: None,
            boot_only: false,
            app: None,
            asked: None,
            unserved: Vec::new(),
            parked: None,
        }
    }

    #[test]
    fn a_module_that_ships_it_but_is_not_served_is_named() {
        let d = tempfile::tempdir().unwrap();
        for (m, flag) in [("off", Some("disable")), ("skip", Some("skip_mount")), ("listed", None), ("on", None)] {
            let dir = d.path().join(m).join("system/product/etc");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("p.conf"), "x").unwrap();
            if let Some(f) = flag {
                std::fs::write(d.path().join(m).join(f), "").unwrap();
            }
        }
        let listed = std::iter::once("listed".to_string()).collect();
        let got = unserved_owners(d.path(), Path::new("/product/etc/p.conf"), &listed);
        assert_eq!(got.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), ["listed", "off", "skip"]);
        assert!(unserved_owners(d.path(), Path::new("/product/etc/other"), &listed).is_empty());

        let mut f = facts();
        f.unserved = got;
        let l = lines(&f);
        assert_eq!(l[0].1, "no active module ships it");
        assert!(l[2].1.contains("off") && l[2].1.contains("disabled"), "{}", l[2].1);
        f.parked = Some("3 failed boots".into());
        assert_eq!(lines(&f)[0].0, "parked");
    }

    #[test]
    fn says_what_each_source_found() {
        let mut f = facts();
        assert_eq!(lines(&f)[0].1, "no module ships it");
        assert!(lines(&f)[1].1.contains("apps see stock"));
        f.refused = vec![("M".into(), "a directory target")];
        f.live = None;
        f.app = Some(AppView {
            name: "com.b".into(),
            uid: Ok(Some(10123)),
            hidden: Some(true),
            saved: false,
            paused: false,
            rules: None,
        });
        let l = lines(&f);
        assert_eq!(l[0].1, "refused");
        assert_eq!(l[1].1, "M: a directory target");
        assert!(l[2].1.starts_with("unknown"), "{}", l[2].1);
        assert!(l.last().unwrap().1.contains("could not be read"));
    }

    #[test]
    fn the_app_line_follows_the_rule_that_applies_to_it() {
        let view = |rule: &str, hidden: bool| AppView {
            name: "com.b".into(),
            uid: Ok(Some(10123)),
            hidden: Some(hidden),
            saved: false,
            paused: false,
            rules: Some(crate::nm::parse_list(rule)),
        };
        let line = |rule: &str, hidden: bool| app_line(&view(rule, hidden), &[], &Ok(None));
        let inject = "/system/etc/x -> /data/adb/modules/M/system/etc/x\n";
        assert!(line(inject, false).ends_with("it sees /data/adb/modules/M/system/etc/x"));
        assert!(line(inject, true).contains("sees the stock file"));
        let public = "/system/etc/x -> /data/adb/modules/M/system/etc/x (public)\n";
        assert!(line(public, true).contains("the rule is public: it sees /data/adb/modules/M"));
        let excluded = "/system/etc/x -> /data/adb/modules/M/system/etc/x [DENY: 10123]\n";
        assert!(line(excluded, false).contains("outside the rule's scope"));
        assert!(line("/system/etc/x (whiteout)\n", false).contains("hidden from it"));
        assert!(line("/system/etc/x (whiteout)\n", true).contains("sees the stock file"));
        assert!(line("", false).contains("nothing is served here"));
        let shown = AppView { paused: true, saved: true, ..view(inject, false) };
        assert!(app_line(&shown, &[], &Ok(None)).contains("is shown until the next reboot"));
        let mut a = view("", false);
        a.uid = Err("packages.list: permission denied".into());
        assert!(app_line(&a, &[], &Ok(None)).contains("could not be looked up"));
        a.uid = Ok(None);
        assert!(app_line(&a, &[], &Ok(None)).ends_with("is not installed"));
        let single = "/system/etc/x -> /data/adb/modules/M/system/etc/x [UID: 10456]\n";
        assert!(line(single, false).contains("outside the rule's scope"), "another app's rule");
    }

    #[test]
    fn the_app_line_checks_an_ancestor_whiteout_s_scope_and_a_bind() {
        let view = |hidden| AppView {
            name: "com.b".into(),
            uid: Ok(Some(10123)),
            hidden: Some(hidden),
            saved: false,
            paused: false,
            rules: Some(Vec::new()),
        };
        let all = crate::nm::parse_list("/system/etc (whiteout)\n");
        assert!(app_line(&view(false), &all, &Ok(None)).contains("/system/etc is hidden"));
        assert!(app_line(&view(true), &all, &Ok(None)).contains("sees the stock file"));
        let not_b = crate::nm::parse_list(
            "/system/etc (whiteout) [SCOPE: 0-4294967295] [DENY: 10123]\n",
        );
        assert!(app_line(&view(false), &not_b, &Ok(None)).contains("sees the stock file"));
        let bound = Ok(Some(PathBuf::from("/data/adb/modules/M/my_product/etc/x")));
        assert!(app_line(&view(false), &[], &bound)
            .contains("a my_* bind serves /data/adb/modules/M/my_product/etc/x"));
        assert!(app_line(&view(false), &[], &Err("denied".into())).contains("is unknown"));
    }

    #[test]
    fn a_bind_on_the_path_or_a_parent_names_what_it_serves_there() {
        let b = vec![(
            PathBuf::from("/my_product/etc"),
            PathBuf::from("/data/adb/modules/M/my_product/etc"),
        )];
        assert_eq!(
            bound_source(&b, Path::new("/my_product/etc/x.xml")),
            Some(PathBuf::from("/data/adb/modules/M/my_product/etc/x.xml"))
        );
        assert_eq!(bound_source(&b, Path::new("/my_product/etc")), Some(b[0].1.clone()));
        assert_eq!(bound_source(&b, Path::new("/my_product/etcx")), None);
    }
}
