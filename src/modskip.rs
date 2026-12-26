//! The module skip list: modules the Suite serves nothing from, while they stay enabled and
//! their scripts still run. The file name is older than the hide list's move to uidhide.

use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::absorb::{is_hook_framework, SKIP_FILE, SKIP_FILE_LEGACY};
use crate::statefile::list_entries;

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
    list_entries(raw).into_iter().map(str::to_string).collect()
}

fn read_raw(path: &str) -> Result<String> {
    match fs::read_to_string(path) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e).with_context(|| format!("read {path}")),
    }
}

/// `raw` with `id` added or removed, comments kept. None when nothing would change.
fn edited(raw: &str, id: &str, add: bool) -> Option<String> {
    let has = entries(raw).iter().any(|e| e == id);
    if add == has {
        return None;
    }
    let mut out: Vec<&str> = raw.lines().filter(|l| add || list_entries(l) != [id]).collect();
    if add {
        out.push(id);
    }
    let mut s = out.join("\n");
    s.push('\n');
    Some(s)
}

pub fn run_list() -> Result<()> {
    let raw = read_raw(FILE)?;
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
    let (hooks, by_path) = crate::absorb::left_by_path();
    let (mut left, mut always, mut paths) = (Vec::new(), Vec::new(), Vec::new());
    let mut listed = entries(&read_raw(SKIP_FILE)?);
    listed.extend(entries(&read_raw(SKIP_FILE_LEGACY)?));
    if let Ok(dirs) = fs::read_dir(MODULES_DIR) {
        for d in dirs.flatten() {
            let Ok(id) = d.file_name().into_string() else { continue };
            if always_left(&id) || hooks.contains(&id) {
                always.push(id);
            } else if listed.contains(&id) {
                left.push(id);
            } else if by_path.contains(&id) {
                paths.push(id);
            }
        }
    }
    left.sort();
    always.sort();
    paths.sort();
    for id in left {
        println!("{id}\tmounts left alone");
    }
    for id in always {
        println!("{id}\tmounts always left alone");
    }
    for id in paths {
        println!("{id}\tmounts left alone by a path in absorb-skip.txt");
    }
    for (id, n) in crate::absorb::absorbed_by_module() {
        println!("{id}\town mounts taken over · {n} file(s)");
    }
    run_takeover(None)?;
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
    match edited(&read_raw(FILE)?, id, true) {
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
                     them, or run `nomount module leave {id}` to leave its mounts alone"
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
    match edited(&read_raw(FILE)?, id, false) {
        None => println!("ok: {id} was not skipped"),
        Some(s) => {
            crate::statefile::write_atomic(FILE, s).with_context(|| format!("write {FILE}"))?;
            println!("ok: {id} unskipped - Reload or reboot to serve it");
        }
    }
    Ok(())
}

/// The switch for every module: whether boot takes over the mounts they make themselves.
pub fn run_takeover(state: Option<&str>) -> Result<()> {
    let Some(want) = state else {
        println!("take over other modules' mounts: {}", if crate::absorb::auto_takeover()? { "on" } else { "off" });
        return Ok(());
    };
    let _pass = crate::mount::edit_lock()?;
    let file = crate::absorb::AUTO_FILE;
    crate::statefile::write_atomic(file, format!("{want}\n")).with_context(|| format!("write {file}"))?;
    if want == "off" {
        println!("ok: off - from the next reboot every module's own mounts are left alone, and apps can see them");
    } else {
        println!("ok: on - other modules' own mounts are taken over from the next reboot");
    }
    Ok(())
}

/// Left alone whatever absorb-skip.txt says.
fn always_left(id: &str) -> bool {
    is_hook_framework(&Path::new(MODULES_DIR).join(id))
}

pub fn run_leave(id: &str) -> Result<()> {
    if !valid_id(id) {
        bail!("'{id}' is not a module id (letters, digits, . _ - only)");
    }
    if always_left(id) {
        println!("ok: {id} is a hook framework, so its mounts are already left alone");
        return Ok(());
    }
    let _pass = crate::mount::edit_lock()?;
    if entries(&read_raw(SKIP_FILE_LEGACY)?).iter().any(|e| e == id) {
        println!("ok: {id}'s mounts are already left alone");
        return Ok(());
    }
    match edited(&read_raw(SKIP_FILE)?, id, true) {
        None => println!("ok: {id}'s mounts are already left alone"),
        Some(s) => {
            crate::statefile::write_atomic(SKIP_FILE, s).with_context(|| format!("write {SKIP_FILE}"))?;
            println!("ok: {id}'s own mounts are left alone after a reboot - apps can see them");
        }
    }
    Ok(())
}

pub fn run_unleave(id: &str) -> Result<()> {
    if always_left(id) {
        bail!("{id} is a hook framework, and the Suite always leaves its mounts alone");
    }
    let _pass = crate::mount::edit_lock()?;
    let mut changed = false;
    for f in [SKIP_FILE, SKIP_FILE_LEGACY] {
        if let Some(s) = edited(&read_raw(f)?, id, false) {
            crate::statefile::write_atomic(f, s).with_context(|| format!("write {f}"))?;
            changed = true;
        }
    }
    if changed {
        println!("ok: {id}'s own mounts are taken over again after a reboot");
    } else {
        println!("ok: {id} was not on the list");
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
        let raw = "\u{feff}foo\n/system/bin/foo\nfoobar\nfoo # adaway\n# foo\n";
        assert_eq!(edited(raw, "foo", false).as_deref(), Some("/system/bin/foo\nfoobar\n# foo\n"));
    }
}
