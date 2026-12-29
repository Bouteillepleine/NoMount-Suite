//! public.txt: paths served to every app, hidden ones included. `nomount public`.

use std::path::{Component, Path};

use anyhow::{bail, Context, Result};

use crate::pmcache::DECLARED;

/// The path the way public.txt and the engine compare it: absolute, single slashes, no `.`
/// or `..`. None for anything else, a `#` or a control character included.
pub fn normalise(p: &str) -> Option<String> {
    if p.trim() != p || p.chars().any(|c| c.is_control() || c == '#') {
        return None;
    }
    let mut c = Path::new(p).components();
    if c.next() != Some(Component::RootDir) {
        return None;
    }
    let mut out = String::new();
    for x in c {
        let Component::Normal(n) = x else { return None };
        out.push('/');
        out.push_str(n.to_str()?);
    }
    (!out.is_empty()).then_some(out)
}

/// The paths, in file order, without comments.
pub fn entries(raw: &str) -> Vec<String> {
    raw.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|p| p.starts_with('/'))
        .map(str::to_owned)
        .collect()
}

fn entry_of(line: &str) -> &str {
    line.split('#').next().unwrap_or("").trim()
}

fn read_raw() -> Result<String> {
    match std::fs::read_to_string(DECLARED) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e).with_context(|| format!("read {DECLARED}")),
    }
}

/// `raw` with `paths` added or removed, comments kept, and how many changed.
fn edited(raw: &str, paths: &[String], add: bool) -> (String, usize) {
    let have = entries(raw);
    let mut out: Vec<&str> =
        raw.lines().filter(|l| add || !paths.iter().any(|p| p == entry_of(l))).collect();
    let mut n = raw.lines().count() - out.len();
    if add {
        for p in paths {
            if !have.contains(p) && !out.contains(&p.as_str()) {
                out.push(p);
                n += 1;
            }
        }
    }
    let mut s = out.join("\n");
    if !s.is_empty() {
        s.push('\n');
    }
    (s, n)
}

fn parse_all(paths: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for p in paths {
        match normalise(p) {
            Some(n) => out.push(n),
            None => bail!("'{p}' cannot be listed: give an absolute file path (one line, no . or .. or #)"),
        }
    }
    Ok(out)
}

pub fn run_list() -> Result<()> {
    let list = entries(&read_raw()?);
    if list.is_empty() {
        println!("no paths in {DECLARED}");
        return Ok(());
    }
    let applied = crate::pmcache::applied_public();
    let live = live_flags();
    let planned = crate::rulestate::read();
    let absorbed = crate::absorb::absorbed_pairs();
    for p in list {
        let state = state_of(
            applied.as_ref().map(|a| a.contains(&p)),
            live.as_ref().and_then(|l| l.get(Path::new(&p)).copied()),
            waits_for_boot(
                Path::new(&p),
                planned.contains_key(Path::new(&p)),
                absorbed.iter().any(|(t, _)| t == Path::new(&p)),
            ),
        );
        println!("{p}\t{state}");
    }
    Ok(())
}

/// (public, replaces a stock file) for each live rule. None when the engine cannot say.
fn live_flags() -> Option<std::collections::HashMap<std::path::PathBuf, (bool, bool)>> {
    let nm = crate::nm::Nm::new();
    let stock = nm.stock_rules()?;
    let rules = crate::nm::parse_list(&nm.list_retry().ok()?);
    Some(
        rules
            .into_iter()
            .filter(|r| r.uid == 0 && r.kind == crate::nm::LiveKind::Inject)
            .filter_map(|r| Some((r.public, *stock.get(&r.target)?, r.target)))
            .map(|(p, s, t)| (t, (p, s)))
            .collect(),
    )
}

/// Reload adds a planned rule again, except on my_*. One only taken over waits for the boot pass.
fn waits_for_boot(target: &Path, planned: bool, absorbed: bool) -> bool {
    if planned { crate::mount::deferred_to_boot(target) } else { absorbed }
}

/// `applied`: a pass has seen this entry. `live`: (public, replaces stock) of its rule.
/// `at_boot`: only the boot pass adds the rule again.
fn state_of(applied: Option<bool>, live: Option<(bool, bool)>, at_boot: bool) -> &'static str {
    match (applied, live) {
        (_, Some((false, true))) => "stays hidden: it replaces a stock file",
        (Some(true), Some((false, false))) => "not applied yet - reboot",
        (Some(true), _) => "applied",
        (Some(false), _) if at_boot => "not applied yet - reboot",
        (Some(false), _) => "not applied yet - Reload",
        (None, _) => "saved",
    }
}

pub fn run_edit(paths: &[String], add: bool) -> Result<()> {
    let paths = parse_all(paths)?;
    let _pass = crate::mount::edit_lock()?;
    let (body, n) = edited(&read_raw()?, &paths, add);
    if n == 0 {
        println!("ok: nothing to change");
        return Ok(());
    }
    crate::statefile::write_atomic(DECLARED, body).with_context(|| format!("write {DECLARED}"))?;
    println!(
        "ok: {n} path(s) {} - Reload to apply. Apps already running keep what they see until \
         they restart.",
        if add { "added" } else { "removed" }
    );
    if add {
        if let Some(live) = live_flags() {
            for p in paths.iter().filter(|p| live.get(Path::new(p)) == Some(&(false, true))) {
                println!("{p} replaces a stock file, so hidden apps keep getting the stock one");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_spelled_the_way_the_engine_compares_them() {
        assert_eq!(normalise("/system/lib64/a.so").as_deref(), Some("/system/lib64/a.so"));
        assert_eq!(normalise("//system/./lib64/").as_deref(), Some("/system/lib64"));
        for bad in ["", "/", "system/a", "/system/../a", "/a#b", " /a", "/a\n/b", "/a\t"] {
            assert_eq!(normalise(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn an_entry_the_engine_keeps_hidden_is_not_called_applied() {
        assert_eq!(state_of(Some(true), Some((true, false)), false), "applied");
        assert_eq!(state_of(Some(true), None, false), "applied", "no rule, or an engine that cannot say");
        assert!(state_of(Some(true), Some((false, true)), false).starts_with("stays hidden"));
        assert!(state_of(Some(true), Some((false, false)), false).starts_with("not applied"));
        assert!(state_of(Some(false), Some((false, false)), false).ends_with("Reload"));
        assert!(state_of(Some(false), Some((false, false)), true).ends_with("reboot"), "Reload never re-adds it");
        let waits = |t, planned, absorbed| waits_for_boot(Path::new(t), planned, absorbed);
        assert!(!waits("/product/app/X/X.apk", true, true));
        assert!(waits("/product/app/X/X.apk", false, true));
        assert!(waits("/my_product/app/X/X.apk", true, true), "Reload leaves my_* alone");
    }

    #[test]
    fn edits_keep_comments_and_count_what_changed() {
        let raw = "# mine\n/a\n/b # why\n";
        let p = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(edited(raw, &p(&["/c", "/a", "/c"]), true), ("# mine\n/a\n/b # why\n/c\n".into(), 1));
        assert_eq!(edited(raw, &p(&["/b"]), false), ("# mine\n/a\n".into(), 1));
        assert_eq!(edited(raw, &p(&["/z"]), false).1, 0);
        assert_eq!(edited("", &p(&["/a"]), true), ("/a\n".into(), 1));
        assert_eq!(edited("/a\n", &p(&["/a"]), false), (String::new(), 1));
        assert_eq!(entries(raw), ["/a", "/b"]);
    }
}
