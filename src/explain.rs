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

#[cfg(test)]
mod tests {
    use super::*;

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
