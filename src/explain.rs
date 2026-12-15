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
    under_whiteout: Option<PathBuf>,
    durable_whiteout: bool,
    absorbed_from: Option<PathBuf>,
    boot_only: bool,
    app: Option<AppView>,
}

struct AppView {
    name: String,
    uid: Option<u32>,
    // None: the engine's hide list could not be read.
    hidden: Option<bool>,
}

fn kind_word(k: &PlanKind) -> &'static str {
    match k {
        PlanKind::Inject => "inject",
        PlanKind::Whiteout => "whiteout",
        PlanKind::Bind => "bind",
    }
}

fn gather(path: &Path, as_pkg: Option<&str>) -> Result<Facts> {
    let (plan, _skipped, refused) = crate::mount::collect_plan()?;
    let (plan, collisions) = crate::mount::dedupe_by_target(plan);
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
                }
                if !r.deny.is_empty() {
                    let d: Vec<String> = r.deny.iter().map(u32::to_string).collect();
                    scope.push_str(&format!(", not to appids {}", d.join(",")));
                }
                format!("{what}{scope}")
            })
            .collect()
    });
    let under_whiteout = rules.as_ref().and_then(|rs| {
        rs.iter()
            .filter(|r| r.kind == crate::nm::LiveKind::Whiteout && r.target != path)
            .find(|r| path.starts_with(&r.target))
            .map(|r| r.target.clone())
    });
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
            Ok(crate::blocklist::Resolved::Uid(u)) => Some(u),
            _ => None,
        };
        let hidden = uid.and_then(|u| {
            nm.uid_list_live().ok().map(|live| {
                live.iter().any(|l| crate::blocklist::appid(*l) == crate::blocklist::appid(u))
            })
        });
        AppView { name: pkg.to_string(), uid, hidden }
    });

    Ok(Facts {
        path: path.to_path_buf(),
        plan: planned,
        refused,
        losers,
        live,
        under_whiteout,
        durable_whiteout,
        absorbed_from,
        boot_only: crate::mount::deferred_to_boot(path),
        app,
    })
}

fn lines(f: &Facts) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    out.push((
        "plan",
        match &f.plan {
            Some((m, k, _)) if *k == "whiteout" => format!("hidden by module {m}"),
            Some((m, k, s)) => format!("{k} from {} (module {m})", s.display()),
            None if !f.refused.is_empty() => "refused".to_string(),
            None => "no module ships it".to_string(),
        },
    ));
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
            Some(v) if v.is_empty() => "not in the engine's rule table: apps see stock".to_string(),
            Some(v) => v.join("; "),
        },
    ));
    if let Some(w) = &f.under_whiteout {
        out.push(("inside", format!("{} is hidden, so this is too", w.display())));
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
        out.push((
            "app",
            match (a.uid, a.hidden) {
                (None, _) => format!("{} is not installed", a.name),
                (Some(u), Some(true)) => {
                    format!("{} (uid {u}) is on the hide list: it sees the stock file", a.name)
                }
                (Some(u), Some(false)) => format!("{} (uid {u}) is not hidden: it sees what is live", a.name),
                (Some(u), None) => format!("{} (uid {u}): the engine's hide list could not be read", a.name),
            },
        ));
    }
    out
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
            under_whiteout: None,
            durable_whiteout: false,
            absorbed_from: None,
            boot_only: false,
            app: None,
        }
    }

    #[test]
    fn says_what_each_source_found() {
        let mut f = facts();
        assert_eq!(lines(&f)[0].1, "no module ships it");
        assert!(lines(&f)[1].1.contains("apps see stock"));
        f.refused = vec![("M".into(), "a directory target")];
        f.live = None;
        f.app = Some(AppView { name: "com.b".into(), uid: Some(10123), hidden: Some(true) });
        let l = lines(&f);
        assert_eq!(l[0].1, "refused");
        assert_eq!(l[1].1, "M: a directory target");
        assert!(l[2].1.starts_with("unknown"), "{}", l[2].1);
        assert!(l.last().unwrap().1.contains("sees the stock file"));
    }
}
