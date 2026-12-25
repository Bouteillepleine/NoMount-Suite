//! `nomount config export|import`: the files that hold what the user chose, as one text
//! file to keep across a reflash or move to another phone. Derived and runtime state stays
//! out: the passes rebuild it.

use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};

const DIR: &str = "/data/adb/nomount";
const HEADER: &str = "# nomount config v1";
const MARK: &str = "=== ";
const MAX_FILE: usize = 1 << 20;

/// What the user chose. Everything else in the state directory is rebuilt by a pass.
pub const INTENT: &[&str] = &[
    "uidhide",
    "uidhide.conf",
    "whiteouts.txt",
    "spoof.conf",
    "uidconceal",
    "ghostpaths",
    "apkscope",
    "public.txt",
    "accepted.list",
    "absorb-skip.txt",
    "absorb.conf",
    "my_hookless",
    "blocklist",
];

fn render(files: &[(&str, String)]) -> String {
    let mut out = format!("{HEADER} · Suite v{}\n", env!("CARGO_PKG_VERSION"));
    for (name, body) in files {
        out.push_str(MARK);
        out.push_str(name);
        out.push('\n');
        out.push_str(body);
        if !body.is_empty() && !body.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

fn parse(raw: &str) -> Result<Vec<(String, String)>> {
    let mut lines = raw.lines();
    if !lines.next().is_some_and(|l| l.starts_with(HEADER)) {
        bail!("not a nomount config export (the first line is not \"{HEADER}\")");
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some(name) = line.strip_prefix(MARK) {
            let name = name.trim();
            if !INTENT.contains(&name) {
                bail!("'{name}' is not a settings file this Suite exports");
            }
            if out.iter().any(|(n, _)| n == name) {
                bail!("'{name}' appears twice");
            }
            out.push((name.to_string(), String::new()));
            continue;
        }
        let Some((_, body)) = out.last_mut() else {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            bail!("text before the first \"{MARK}<file>\" line");
        };
        body.push_str(line);
        body.push('\n');
        if body.len() > MAX_FILE {
            bail!("one section is over {MAX_FILE} bytes");
        }
    }
    for (name, body) in &out {
        if body.contains('\0') {
            bail!("'{name}' holds a NUL byte");
        }
        if name == "absorb.conf" && crate::absorb::parse_auto(body).is_none() {
            bail!("'{name}' holds neither on nor off");
        }
        // A line starting with the marker would split the file on the next export.
        if body.lines().any(|l| l.starts_with(MARK)) {
            bail!("'{name}' holds a line starting with \"{MARK}\"");
        }
    }
    Ok(out)
}

pub fn run_export(file: &str) -> Result<()> {
    let mut files: Vec<(&str, String)> = Vec::new();
    for name in INTENT {
        match fs::read_to_string(Path::new(DIR).join(name)) {
            Ok(body) => {
                if body.lines().any(|l| l.starts_with(MARK)) {
                    bail!("{name} holds a line starting with \"{MARK}\", which this format cannot carry");
                }
                files.push((name, body));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("read {DIR}/{name}")),
        }
    }
    crate::statefile::write_atomic(file, render(&files)).with_context(|| format!("write {file}"))?;
    let names: Vec<&str> = files.iter().map(|(n, _)| *n).collect();
    println!(
        "ok: {} file(s) to {file}: {}. It names the apps you hide from; keep it private.",
        files.len(),
        if names.is_empty() { "none set".to_string() } else { names.join(", ") }
    );
    Ok(())
}

/// Exact hide-list entries, globs left out: a pass never applies a glob hit below the range.
/// The legacy file is read as the pass reads it: only while uidhide does not exist, and it is
/// also the module skip list.
fn exact_hide_entries(files: &[(String, String)], uidhide_exists: bool) -> Vec<&str> {
    let legacy_read = !uidhide_exists && !files.iter().any(|(n, _)| n == "uidhide");
    let mut out = Vec::new();
    for (name, body) in files {
        let legacy = name == "blocklist";
        if (name != "uidhide" && !legacy) || (legacy && !legacy_read) {
            continue;
        }
        for e in crate::statefile::list_entries(body) {
            if crate::blocklist::is_pattern(e) || (legacy && !crate::blocklist::legacy_app(e)) {
                continue;
            }
            out.push(e);
        }
    }
    out
}

/// Exact hide-list entries below the app range, which `uid block` takes only with --force.
fn below_app_range(files: &[(String, String)], installed: &[(String, u32)], uidhide_exists: bool) -> Vec<String> {
    let mut out = Vec::new();
    for e in exact_hide_entries(files, uidhide_exists) {
        if let Ok(crate::blocklist::Resolved::Uid(u)) = crate::blocklist::resolve_in(e, installed) {
            if u < crate::blocklist::FIRST_APP_APPID {
                out.push(e.to_string());
            }
        }
    }
    out
}

fn stage(tmp: &Path, body: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(tmp)?;
    f.write_all(body.as_bytes())?;
    f.sync_all()
}

pub fn run_import(file: &str, dry_run: bool, force: bool) -> Result<()> {
    let raw = fs::read_to_string(file).with_context(|| format!("read {file}"))?;
    let files = parse(&raw)?;
    if files.is_empty() {
        println!("nothing to import: {file} names no settings file");
        return Ok(());
    }
    let uidhide_exists = Path::new(crate::blocklist::BLOCKLIST_PATH).exists();
    let installed = crate::blocklist::installed_packages();
    if installed.is_none()
        && !force
        && exact_hide_entries(&files, uidhide_exists).iter().any(|e| !e.bytes().all(|b| b.is_ascii_digit()))
    {
        bail!(
            "the installed-package map could not be read, so whether the hide list names an app \
             below the app range cannot be checked. Retry when `pm list packages` works, or pass \
             --force. Nothing was written."
        );
    }
    let low = below_app_range(&files, &installed.unwrap_or_default(), uidhide_exists);
    if !low.is_empty() && !force {
        let which = if crate::blocklist::redact_hide_list() { format!("{} entr(ies)", low.len()) } else { low.join(", ") };
        bail!(
            "the hide list holds {which} below the app range, which hides injections from Android \
             itself. Remove them from {file}, or pass --force if you mean it. Nothing was written."
        );
    }
    let _pass = if dry_run { None } else { Some(crate::mount::edit_lock()?) };
    // Every changed file is written beside its target first, so a failed write leaves none
    // of them replaced.
    let mut staged: Vec<(std::path::PathBuf, std::path::PathBuf, &str, bool)> = Vec::new();
    let mut changed = 0;
    for (name, body) in &files {
        let path = Path::new(DIR).join(name);
        let now = fs::read_to_string(&path).ok();
        if now.as_deref() == Some(body.as_str()) {
            println!("{name}\tunchanged");
            continue;
        }
        changed += 1;
        if dry_run {
            println!("{name}\twould be {}", if now.is_some() { "replaced" } else { "created" });
            continue;
        }
        let tmp = Path::new(DIR).join(format!(".{name}.import.{}", std::process::id()));
        if let Err(e) = stage(&tmp, body) {
            let _ = fs::remove_file(&tmp);
            for (t, ..) in &staged {
                let _ = fs::remove_file(t);
            }
            return Err(e).with_context(|| format!("write {}: nothing was imported", path.display()));
        }
        staged.push((tmp, path, name, now.is_some()));
    }
    for (i, (tmp, path, name, existed)) in staged.iter().enumerate() {
        if let Err(e) = fs::rename(tmp, path) {
            for (t, ..) in &staged[i..] {
                let _ = fs::remove_file(t);
            }
            return Err(e).with_context(|| format!("replace {}: only the files listed above were imported", path.display()));
        }
        println!("{name}\t{}", if *existed { "replaced" } else { "created" });
    }
    if let Ok(d) = fs::File::open(DIR) {
        let _ = d.sync_all();
    }
    if dry_run {
        println!("dry run: {changed} file(s) would change, nothing was written");
    } else if changed > 0 {
        println!("ok: {changed} file(s) written. Reboot to apply them.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_round_trip_keeps_every_byte() {
        let files = vec![("uidhide", "com.a\ncom.b.*\n".to_string()), ("whiteouts.txt", "/system/x".to_string())];
        let back = parse(&render(&files)).unwrap();
        assert_eq!(back[0], ("uidhide".to_string(), "com.a\ncom.b.*\n".to_string()));
        assert_eq!(back[1], ("whiteouts.txt".to_string(), "/system/x\n".to_string()));
    }

    #[test]
    fn flags_exact_entries_below_the_app_range() {
        let installed = vec![("android".to_string(), 1000), ("com.bank".to_string(), 10123)];
        let files = vec![
            ("uidhide".to_string(), "com.bank\nandroid\n2000 # shell\ncom.and*\n".to_string()),
            ("whiteouts.txt".to_string(), "1000\n".to_string()),
        ];
        assert_eq!(below_app_range(&files, &installed, false), vec!["android", "2000"]);
        let legacy = vec![("blocklist".to_string(), "somemodule\n1000\n".to_string())];
        assert_eq!(below_app_range(&legacy, &installed, false), vec!["1000"], "a module id is not an app");
        assert!(below_app_range(&legacy, &installed, true).is_empty(), "the pass ignores it beside uidhide");
        let both = vec![("uidhide".to_string(), "com.bank\n".to_string()), legacy[0].clone()];
        assert!(below_app_range(&both, &installed, false).is_empty(), "and beside an imported one");
    }

    #[test]
    fn refuses_what_it_would_not_export() {
        assert!(parse("hello\n").is_err());
        assert!(parse(&format!("{HEADER}\n=== ../../etc/passwd\nx\n")).is_err());
        assert!(parse(&format!("{HEADER}\n=== disabled\n")).is_err(), "runtime state");
        assert!(parse(&format!("{HEADER}\n=== pause-next\n")).is_err(), "a pending pause");
        assert!(parse(&format!("{HEADER}\n=== absorb.conf\noff\n")).is_ok());
        assert!(parse(&format!("{HEADER}\n=== absorb.conf\nmaybe\n")).is_err());
        assert!(parse(&format!("{HEADER}\n=== uidhide\na\n=== uidhide\nb\n")).is_err());
        assert!(parse(&format!("{HEADER}\nstray\n=== uidhide\n")).is_err());
        assert!(parse(&format!("{HEADER}\n=== uidhide\na\0b\n")).is_err());
        assert!(parse(&format!("{HEADER} · Suite v1\n# note\n=== uidhide\n")).is_ok());
    }
}
