//! The module skip list: modules the Suite serves nothing from, while they stay enabled and
//! their scripts still run. The file name is older than the hide list's move to uidhide.

use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};

pub const BUILTIN: &[&str] = &["kernelnosu", "scene_swap_controller", "AAaTempSpoof"];
pub const FILE: &str = "/data/adb/nomount/blocklist";
const MODULES_DIR: &str = "/data/adb/modules";

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The ids, without comments or blank lines.
pub fn entries(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

fn read_raw() -> Result<String> {
    match fs::read_to_string(FILE) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e).with_context(|| format!("read {FILE}")),
    }
}

/// `raw` with `id` added or removed, comments kept. None when nothing would change.
fn edited(raw: &str, id: &str, add: bool) -> Option<String> {
    let has = entries(raw).iter().any(|e| e == id);
    if add == has {
        return None;
    }
    let mut out: Vec<&str> = raw.lines().filter(|l| add || l.trim() != id).collect();
    if add {
        out.push(id);
    }
    let mut s = out.join("\n");
    s.push('\n');
    Some(s)
}

pub fn run_list() -> Result<()> {
    let raw = read_raw()?;
    let mut ids: Vec<(String, &str)> = BUILTIN.iter().map(|b| ((*b).to_string(), "built in")).collect();
    for e in entries(&raw) {
        if !ids.iter().any(|(i, _)| *i == e) {
            ids.push((e, "yours"));
        }
    }
    for (id, from) in ids {
        let state = if Path::new(MODULES_DIR).join(&id).is_dir() { "installed" } else { "not installed" };
        println!("{id}\t{from} · {state}");
    }
    Ok(())
}

pub fn run_skip(id: &str) -> Result<()> {
    if !valid_id(id) {
        bail!("'{id}' is not a module id (letters, digits, . _ - only)");
    }
    if BUILTIN.contains(&id) {
        println!("ok: {id} is already skipped (built in)");
        return Ok(());
    }
    let _pass = crate::mount::edit_lock()?;
    match edited(&read_raw()?, id, true) {
        None => println!("ok: {id} is already skipped"),
        Some(s) => {
            crate::statefile::write_atomic(FILE, s).with_context(|| format!("write {FILE}"))?;
            println!(
                "ok: {id} skipped - nothing from it is served after the next Reload or boot; \
                 it stays enabled and its scripts still run"
            );
            let n = crate::absorb::absorbed_from(id);
            if n > 0 {
                println!(
                    "{n} file(s) its own script mounts stay served. Disable the module to stop \
                     them, or add {id} to absorb-skip.txt to leave its mounts alone"
                );
            }
        }
    }
    Ok(())
}

pub fn run_unskip(id: &str) -> Result<()> {
    if BUILTIN.contains(&id) {
        bail!("{id} is on the Suite's built-in skip list, which cannot be changed");
    }
    let _pass = crate::mount::edit_lock()?;
    match edited(&read_raw()?, id, false) {
        None => println!("ok: {id} was not skipped"),
        Some(s) => {
            crate::statefile::write_atomic(FILE, s).with_context(|| format!("write {FILE}"))?;
            println!("ok: {id} unskipped - Reload or reboot to serve it");
        }
    }
    Ok(())
}

pub fn run_serve(id: &str) -> Result<()> {
    if !valid_id(id) {
        bail!("'{id}' is not a module id (letters, digits, . _ - only)");
    }
    let dir = Path::new(MODULES_DIR).join(id);
    if !dir.is_dir() {
        bail!("{id} is not installed");
    }
    let m = dir.join("skip_mount");
    match fs::remove_file(&m) {
        Ok(()) => println!("ok: removed {} - Reload or reboot to serve {id}", m.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("ok: {id} has no skip_mount marker")
        }
        Err(e) => return Err(e).with_context(|| format!("remove {}", m.display())),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_plain_names() {
        for ok in ["zygisk_lsposed", "meta-x", "a.b"] {
            assert!(valid_id(ok), "{ok}");
        }
        for bad in ["", ".", "..", ".hidden", "a/b", "a b", "x\n"] {
            assert!(!valid_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn edits_keep_comments_and_do_nothing_twice() {
        let raw = "# mine\nfoo\n\nbar\n";
        assert_eq!(edited(raw, "baz", true).as_deref(), Some("# mine\nfoo\n\nbar\nbaz\n"));
        assert_eq!(edited(raw, "foo", true), None);
        assert_eq!(edited(raw, "foo", false).as_deref(), Some("# mine\n\nbar\n"));
        assert_eq!(edited(raw, "baz", false), None);
        assert_eq!(edited("", "a", true).as_deref(), Some("a\n"));
        assert_eq!(entries(raw), ["foo", "bar"]);
    }
}
