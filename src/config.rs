//! `nomount config export|import`: the files that hold what the user chose, as one text
//! file to keep across a reflash or move to another phone. Derived and runtime state stays
//! out: the passes rebuild it.

use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};

const DIR: &str = "/data/adb/nomount";
const HEADER: &str = "# nomount config v1";
const MARK: &str = "=== ";
/// Settings that did not exist at the export; an import removes them again.
const UNSET: &str = "# not set:";
const MAX_FILE: usize = 1 << 20;
/// Entries a dry run prints per file and direction.
const MAX_SHOWN: usize = 200;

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
    let unset: Vec<&str> =
        INTENT.iter().copied().filter(|n| !files.iter().any(|(f, _)| f == n)).collect();
    if !unset.is_empty() {
        out.push_str(&format!("{UNSET} {}\n", unset.join(" ")));
    }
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

/// A package name, a glob over them, or a uid.
fn app_entry(e: &str) -> bool {
    if e.bytes().all(|b| b.is_ascii_digit()) {
        return e.parse::<u32>().is_ok();
    }
    e.len() <= 255
        && e.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'*'))
        && !crate::blocklist::Pattern::parse(e).is_some_and(|p| p.is_err())
}

fn conf_line(name: &str, e: &str) -> bool {
    let Some((k, v)) = e.split_once('=') else { return false };
    let v = v.trim();
    // uidhide.conf is read as written, quotes included.
    let v = if name == "uidhide.conf" { v } else { v.trim_matches(['"', '\'']) };
    match (name, k.trim()) {
        ("uidhide.conf", "hide_isolated") => matches!(v, "0" | "1" | "2" | "3"),
        ("uidhide.conf", "follow_ksu_denylist") => {
            matches!(v.to_ascii_lowercase().as_str(), "0" | "1" | "true" | "false" | "yes" | "no" | "on" | "off")
        }
        // Only fix_shell_tmp is still read; an older install's other keys do nothing.
        ("spoof.conf", "fix_shell_tmp") => matches!(v, "0" | "1"),
        ("spoof.conf", k) => !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        _ => false,
    }
}

/// The file may come from anyone, so every entry has to pass what typing it would.
fn check_values(name: &str, body: &str) -> Result<()> {
    if body.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\t')) {
        bail!("'{name}' holds a control character");
    }
    if name == "absorb.conf" && crate::absorb::parse_auto(body).is_none() {
        bail!("'{name}' holds neither on nor off");
    }
    // Its readers take no comment after a value.
    let entries: Vec<&str> = if name == "uidhide.conf" {
        body.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect()
    } else {
        crate::statefile::list_entries(body)
    };
    for e in entries {
        let ok = match name {
            "uidhide" | "uidconceal" | "apkscope" => app_entry(e),
            "uidhide.conf" | "spoof.conf" => conf_line(name, e),
            "whiteouts.txt" => {
                crate::whiteout::validate(e).with_context(|| format!("'{name}'"))?;
                true
            }
            "ghostpaths" => (e.starts_with('/') || e.starts_with('@')) && crate::ghost::ghost_rule_ok(e),
            "public.txt" => {
                let e = e.split('#').next().unwrap_or_default().trim();
                e.is_empty() || crate::public::normalise(e).as_deref() == Some(e)
            }
            "absorb-skip.txt" => e == "/" || crate::modskip::valid_id(e) || crate::public::normalise(e).is_some(),
            "blocklist" => crate::modskip::valid_id(e) || app_entry(e),
            _ => e.len() <= 200,
        };
        if !ok {
            bail!("'{name}' holds an entry it cannot take: {}", e.chars().take(120).collect::<String>().escape_debug());
        }
    }
    Ok(())
}

/// Entries `new` has and `old` lacks.
fn only_in<'a>(new: &'a str, old: &str) -> Vec<&'a str> {
    let old: std::collections::HashSet<&str> = crate::statefile::list_entries(old).into_iter().collect();
    crate::statefile::list_entries(new).into_iter().filter(|e| !old.contains(e)).collect()
}

fn print_diff(old: &str, new: &str) {
    for (sign, list) in [('+', only_in(new, old)), ('-', only_in(old, new))] {
        for e in list.iter().take(MAX_SHOWN) {
            println!("  {sign} {}", e.escape_debug());
        }
        if list.len() > MAX_SHOWN {
            println!("  {sign} and {} more", list.len() - MAX_SHOWN);
        }
    }
}

fn read_capped(file: &str) -> Result<String> {
    use std::io::Read;
    if !fs::metadata(file).with_context(|| format!("read {file}"))?.is_file() {
        bail!("{file} is not a regular file");
    }
    let mut raw = String::new();
    let f = fs::File::open(file).with_context(|| format!("read {file}"))?;
    f.take(MAX_FILE as u64 + 1).read_to_string(&mut raw).with_context(|| format!("read {file}"))?;
    if raw.len() > MAX_FILE {
        bail!("{file} is over {MAX_FILE} bytes, too large for a settings file");
    }
    Ok(raw)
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
        check_values(name, body)?;
        // A line starting with the marker would split the file on the next export.
        if body.lines().any(|l| l.starts_with(MARK)) {
            bail!("'{name}' holds a line starting with \"{MARK}\"");
        }
    }
    Ok(out)
}

/// The settings the export says were not set.
fn unset_in(raw: &str, files: &[(String, String)]) -> Result<Vec<&'static str>> {
    let mut out: Vec<&'static str> = Vec::new();
    for l in raw.lines().take_while(|l| !l.starts_with(MARK)).filter_map(|l| l.strip_prefix(UNSET)) {
        for w in l.split_whitespace() {
            if files.iter().any(|(n, _)| n == w) {
                bail!("'{w}' is both set and not set");
            }
            out.extend(INTENT.iter().copied().find(|n| *n == w && !out.contains(n)));
        }
    }
    Ok(out)
}

/// Whether a file does the same as no file. These two count by existing.
fn same_as_absent(name: &str, body: &str) -> bool {
    !matches!(name, "my_hookless" | "uidhide") && crate::statefile::list_entries(body).is_empty()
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
    let out = render(&files);
    if out.len() > MAX_FILE {
        bail!("the settings are over {MAX_FILE} bytes together, which import would refuse; nothing was written");
    }
    crate::statefile::write_atomic(file, out).with_context(|| format!("write {file}"))?;
    let names: Vec<&str> = files.iter().map(|(n, _)| *n).collect();
    println!(
        "ok: {} file(s) to {file}: {}. It names the apps you hide from; keep it private.",
        files.len(),
        if names.is_empty() { "none set".to_string() } else { names.join(", ") }
    );
    for (name, body) in &files {
        if let Err(e) = check_values(name, &body.replace("\r\n", "\n")) {
            println!("warning: import will refuse this file until you fix an entry: {e:#}");
        }
    }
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
    let raw = read_capped(file)?;
    let files = parse(&raw)?;
    let unset = unset_in(&raw, &files)?;
    if files.is_empty() && unset.is_empty() {
        println!("nothing to import: {file} names no settings file");
        return Ok(());
    }
    let uidhide_exists =
        Path::new(crate::blocklist::BLOCKLIST_PATH).exists() && !unset.contains(&"uidhide");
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
    // With uidhide going away, the old list already on this phone is the one that is read.
    let mut judged = files.clone();
    if unset.contains(&"uidhide") && !unset.contains(&"blocklist") && !files.iter().any(|(n, _)| n == "blocklist") {
        if let Ok(old) = fs::read_to_string(Path::new(DIR).join("blocklist")) {
            judged.push(("blocklist".into(), old));
        }
    }
    let low = below_app_range(&judged, &installed.unwrap_or_default(), uidhide_exists);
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
            if !crate::blocklist::redact_hide_list() {
                print_diff(now.as_deref().unwrap_or_default(), body);
            }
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
    let mut gone: Vec<(&str, std::path::PathBuf)> = Vec::new();
    for name in &unset {
        let path = Path::new(DIR).join(name);
        let now = match fs::read_to_string(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            r => r.unwrap_or_default(),
        };
        if same_as_absent(name, &now) {
            continue;
        }
        changed += 1;
        if dry_run {
            println!("{name}\twould be removed");
            if !crate::blocklist::redact_hide_list() {
                print_diff(&now, "");
            }
            continue;
        }
        gone.push((name, path));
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
    for (name, path) in &gone {
        fs::remove_file(path)
            .with_context(|| format!("remove {}: only the files listed above were imported", path.display()))?;
        println!("{name}\tremoved");
    }
    if let Ok(d) = fs::File::open(DIR) {
        let _ = d.sync_all();
    }
    if dry_run {
        println!("dry run: {changed} file(s) would change, nothing was written");
    } else if changed > 0 {
        println!("ok: {changed} file(s) changed. Reboot to apply them.");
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
    fn a_setting_absent_at_the_export_is_named() {
        let raw = render(&[("uidhide", "com.a\n".to_string())]);
        let files = parse(&raw).unwrap();
        let unset = unset_in(&raw, &files).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(unset.len(), INTENT.len() - 1);
        assert!(unset.contains(&"blocklist") && !unset.contains(&"uidhide"));
        let old = format!("{HEADER}\n=== uidhide\ncom.a\n");
        assert!(unset_in(&old, &parse(&old).unwrap()).unwrap().is_empty(), "an older export resets nothing");
        let both = format!("{HEADER}\n{UNSET} uidhide\n=== uidhide\ncom.a\n");
        assert!(unset_in(&both, &parse(&both).unwrap()).is_err());
        let odd = format!("{HEADER}\n{UNSET} ../x disabled\n=== uidhide\n{UNSET} blocklist\n");
        assert!(unset_in(&odd, &parse(&odd).unwrap()).unwrap().is_empty(), "only known names, only the head");
        assert!(same_as_absent("blocklist", "\n") && !same_as_absent("my_hookless", ""));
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
    fn every_value_is_checked_like_a_typed_one() {
        for (name, good) in [
            ("uidhide", "com.a.b\n*.detector # mine\n10123\n"),
            ("uidhide.conf", "# note\nhide_isolated = 3\nfollow_ksu_denylist=off\n"),
            ("spoof.conf", "fix_shell_tmp=\"1\"\nold_key=anything\n"),
            ("whiteouts.txt", "/system/app/Example\n"),
            ("ghostpaths", "/data/local/tmp/x\n@socket\n"),
            ("public.txt", "/system/fonts/A.ttf# note\n"),
            ("absorb-skip.txt", "zygisksu\n/system/etc/hosts\n/\n"),
            ("blocklist", "my-module_1\ncom.a.*\n"),
            ("accepted.list", "zero-mount posture\n"),
            ("my_hookless", ""),
        ] {
            assert!(check_values(name, good).is_ok(), "{name}: {:?}", check_values(name, good));
        }
        for (name, bad) in [
            ("uidhide", "com.a;reboot\n"),
            ("uidhide", "*\n"),
            ("uidhide", "99999999999\n"),
            ("uidhide", "com.a\u{1b}[2J\n"),
            ("uidhide.conf", "hide_isolated=9\n"),
            ("uidhide.conf", "other=1\n"),
            ("uidhide.conf", "hide_isolated=\"2\"\n"),
            ("uidhide.conf", "follow_ksu_denylist=1 # mine\n"),
            ("public.txt", "/system//etc/hosts\n"),
            ("spoof.conf", "fix_shell_tmp=$(reboot)\n"),
            ("whiteouts.txt", "/system\n"),
            ("whiteouts.txt", "/system/../data/x\n"),
            ("ghostpaths", "relative\n"),
            ("public.txt", "system/x\n"),
            ("absorb-skip.txt", "../x\n"),
            ("blocklist", "a b\n"),
        ] {
            assert!(check_values(name, bad).is_err(), "{name}: {bad:?}");
        }
    }

    #[test]
    fn a_dry_run_names_what_changes() {
        assert_eq!(only_in("a\nb # x\n", "a\n"), vec!["b"]);
        assert!(only_in("# only a comment\n", "a\n").is_empty());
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
