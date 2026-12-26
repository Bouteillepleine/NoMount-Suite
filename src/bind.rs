
use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

pub(crate) const BINDS_LIST: &str = "/data/adb/nomount/binds.list";
const LOCK_FILE: &str = "/data/adb/nomount/binds.lock";
const SELINUX_XATTR: &[u8] = b"security.selinux\0";

struct Lock(fs::File);
impl Lock {
    fn acquire() -> Result<Lock> {
        let f = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .mode(0o600)
                .open(LOCK_FILE)
                .with_context(|| format!("open {LOCK_FILE}"))?
        };
        let wait = crate::mount::PASS_LOCK_WAIT;
        for _ in 0..(wait * 10) {
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Lock(f));
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        bail!("another process still holds {LOCK_FILE} after {wait}s: {}",
              std::io::Error::last_os_error());
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn cstr(p: &Path) -> Result<CString> {
    CString::new(p.as_os_str().as_encoded_bytes()).context("nul byte in path")
}

/// `None` when the mount table could not be read at all. The two callers want opposite
/// defaults for that case, so neither gets to inherit a silent one.
///
/// Reads bytes rather than a String: one mount point anywhere on the device with a
/// non-UTF-8 byte in it made `read_to_string` fail, and this answer `None`, for every
/// call -- which `apply` reads as "not mounted" and binds a second time on top.
fn mount_state(target: &Path) -> Option<bool> {
    let body = fs::read("/proc/self/mountinfo").ok()?;
    Some(crate::absorb::parse_mountinfo_bytes(&body).iter().any(|r| r.target == target))
}

/// Is the mount already at `target` the one we would have made -- does it come from
/// `source`?
///
/// `mount_state` only asks whether SOMETHING is mounted there. Recording a binds.list row
/// on that basis claims a mount the Suite did not make, and the next pass's `teardown_all`
/// then MNT_DETACHes it and reports success: the path reverts to stock, our content is
/// never served, and nothing records what was destroyed. `None` means the table could not
/// be read, which is not a licence to claim it either.
fn mount_here_is_ours(target: &Path, source: &Path) -> Option<Origin> {
    let body = fs::read("/proc/self/mountinfo").ok()?;
    let rows = crate::absorb::parse_mountinfo_bytes(&body);
    let roots = crate::absorb::fs_roots(&rows);
    // The last row at a path is the one a lookup resolves to.
    let top = rows.iter().rfind(|r| r.target == target)?;
    Some(origin_of(top, &roots, source))
}

/// ksud moves a module it hot-installs over into the first, and renames that to the second
/// at the next (soft) boot before deleting it. Each entry is `<id>.<nanoseconds>`.
const HOT_TRASH: [&str; 2] =
    ["/data/adb/ksu/hot_install_trash", "/data/adb/ksu/hot_install_trash.old"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// The file `source` names now.
    Live,
    /// The file `source` named before its module was updated, removed or hot-installed over.
    /// A soft reboot keeps the mount, and it still serves the old file.
    Replaced,
    Other,
}

fn origin_of(
    r: &crate::absorb::MountRow,
    roots: &std::collections::HashMap<String, PathBuf>,
    source: &Path,
) -> Origin {
    let Some(from) = crate::absorb::source_of(r, roots) else { return Origin::Other };
    if from == source {
        return Origin::Live;
    }
    // d_path() marks a root whose file is gone with "//deleted".
    let bytes = from.as_os_str().as_encoded_bytes();
    let path = match bytes.strip_suffix(b"//deleted") {
        Some(b) => Path::new(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b)),
        None => from.as_path(),
    };
    if path == source || trashed_copy(path, source) { Origin::Replaced } else { Origin::Other }
}

fn trashed_copy(path: &Path, source: &Path) -> bool {
    let Ok(want) = source.strip_prefix(crate::mount::MODULES_DIR) else { return false };
    let Some(rel) = HOT_TRASH.iter().find_map(|d| path.strip_prefix(d).ok()) else { return false };
    let (mut want, mut rel) = (want.components(), rel.components());
    let (Some(id), Some(entry)) = (want.next(), rel.next()) else { return false };
    let (Some(id), Some(entry)) = (id.as_os_str().to_str(), entry.as_os_str().to_str()) else {
        return false;
    };
    entry
        .strip_prefix(id)
        .and_then(|e| e.strip_prefix('.'))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        && want.as_path() == rel.as_path()
}

/// Ask for the length, then read. The fixed 256-byte buffer this replaces did not
/// truncate a longer label -- `lgetxattr` answers ERANGE instead, which read back
/// as "this file has no label", after which `restore_source_label` wrote the
/// hardcoded `adb_data_file` default over the real one on unbind. Two tries,
/// because the label can grow between the sizing call and the read.
fn lgetxattr_vec(c: &CString) -> std::io::Result<Vec<u8>> {
    let name = SELINUX_XATTR.as_ptr() as *const libc::c_char;
    for _ in 0..2 {
        let want = unsafe { libc::lgetxattr(c.as_ptr(), name, std::ptr::null_mut(), 0) };
        if want < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut buf = vec![0u8; want as usize];
        let got = unsafe {
            libc::lgetxattr(c.as_ptr(), name, buf.as_mut_ptr().cast(), buf.len())
        };
        if got >= 0 {
            buf.truncate(got as usize);
            return Ok(buf);
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ERANGE) {
            return Err(e);
        }
    }
    Err(std::io::Error::from_raw_os_error(libc::ERANGE))
}

fn read_selinux(p: &Path) -> Option<Vec<u8>> {
    let c = cstr(p).ok()?;
    let label = lgetxattr_vec(&c).ok()?;
    // An absent and an empty label both read as "nothing to restore", which is
    // what the fixed-buffer version did for n <= 0.
    if label.is_empty() { None } else { Some(label) }
}

/// False when the file is there and did not take the label.
fn restore_selinux(p: &Path, label: &[u8]) -> bool {
    let Ok(c) = cstr(p) else { return true };
    let r = unsafe {
        libc::lsetxattr(c.as_ptr(), SELINUX_XATTR.as_ptr() as *const libc::c_char,
                        label.as_ptr() as *const libc::c_void, label.len(), 0)
    };
    if r == 0 {
        return true;
    }
    let e = std::io::Error::last_os_error();
    if e.kind() == std::io::ErrorKind::NotFound {
        return true;
    }
    eprintln!("nomount: could not put the SELinux label back on {}: {e}", p.display());
    false
}

fn restore_source_label(source: &Path, lbl: &str) -> bool {
    source.as_os_str().is_empty()
        || restore_selinux(source, format!("{}\0", label_to_restore(lbl)).as_bytes())
}

fn label_to_restore(lbl: &str) -> &str {
    if lbl.is_empty() { "u:object_r:adb_data_file:s0" } else { lbl }
}

fn mirror_selinux(source: &Path, target: &Path) -> Result<()> {
    let (sc, tc) = (cstr(source)?, cstr(target)?);
    let name = SELINUX_XATTR.as_ptr() as *const libc::c_char;
    // The errno is in the message because ENODATA (the ROM path carries no label)
    // and EACCES (we cannot read it) want different answers from the reader, and
    // the bare "read selinux label of X" said neither.
    let label = lgetxattr_vec(&tc)
        .map_err(|e| anyhow::anyhow!("read selinux label of {}: {e}", target.display()))?;
    if label.is_empty() {
        bail!("read selinux label of {}: it has none", target.display());
    }
    let r = unsafe {
        libc::lsetxattr(sc.as_ptr(), name, label.as_ptr().cast(), label.len(), 0)
    };
    if r != 0 {
        bail!("set selinux label on {}: {}", source.display(), std::io::Error::last_os_error());
    }
    Ok(())
}

pub enum BindOutcome {
    Bound,
    AlreadyMounted,
}

pub fn apply(source: &Path, target: &Path) -> Result<BindOutcome> {
    let s = source.to_str().context("non-utf8 bind source")?.to_string();
    let t = target.to_str().context("non-utf8 bind target")?.to_string();
    if !target.exists() {
        bail!("bind target missing (new-file unsupported): {t}");
    }
    if fs::symlink_metadata(source).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        bail!(
            "bind source {s} is a symlink; a bind would serve its target instead, with the \
             wrong SELinux label. Ship the file itself"
        );
    }

    let _lock = Lock::acquire()?;
    // Unknown reads as "not mounted" here: binding again over our own bind is recoverable,
    // refusing to bind because we could not look is not.
    while mount_state(target).unwrap_or(false) {
        // Something is mounted here -- but is it OURS? Claiming it otherwise writes a
        // binds.list row for a mount another module made, and teardown_all takes that row
        // at its word on the next pass. Refusing costs this one bind; claiming it costs
        // whoever owns the mount their content, irreversibly, with no record.
        match mount_here_is_ours(target, source) {
            Some(Origin::Live) => {}
            Some(Origin::Replaced) => {
                if let Err(e) = umount_target(target) {
                    bail!("{t} still serves the module's previous file and could not be umounted ({e})");
                }
                continue;
            }
            Some(Origin::Other) => bail!(
                "{t} already carries a mount from somewhere else; binding over it or \
                 recording it as ours would take down content this Suite did not serve"
            ),
            None => bail!(
                "{t} is mounted but the mount table could not be read, so whether it is \
                 ours is unknown; not claiming it"
            ),
        }
        // Still record it. The mount exists either way, and a bind with no row in binds.list is
        // one `unbind` cannot take down and `check` cannot account for - the row is how the
        // Suite knows this mount is its own.
        let lbl = read_selinux(source)
            .map(|l| String::from_utf8_lossy(&l).trim_end_matches('\0').to_string())
            .unwrap_or_default();
        if let Err(e) = append_locked(&t, &s, &lbl) {
            eprintln!(
                "nomount: {t} is already bound but its row could not be recorded ({e}) - \
                 `nomount unbind` will not remove it"
            );
        }
        return Ok(BindOutcome::AlreadyMounted);
    }
    let orig_label = read_selinux(source);
    let lbl = orig_label.as_deref().map(|l| String::from_utf8_lossy(l).trim_end_matches('\0').to_string())
        .unwrap_or_default();
    let newly_recorded = match append_locked(&t, &s, &lbl) {
        Ok(v) => v,
        Err(e) => {
            if let Some(l) = &orig_label { restore_selinux(source, l); }
            bail!("bind of {t} could not be recorded ({e}); not bound");
        }
    };
    if let Err(e) = mirror_selinux(source, target).with_context(|| format!("relabel for bind of {t}")) {
        if newly_recorded { remove_record_locked(&t, &s); }
        if let Some(l) = &orig_label { restore_selinux(source, l); }
        return Err(e);
    }

    let (sc, tc) = (cstr(source)?, cstr(target)?);
    let r = unsafe {
        libc::mount(sc.as_ptr(), tc.as_ptr(), std::ptr::null(), libc::MS_BIND, std::ptr::null())
    };
    if r != 0 {
        if newly_recorded { remove_record_locked(&t, &s); }
        if let Some(l) = &orig_label { restore_selinux(source, l); }
        bail!("bind {} -> {t}: {}", source.display(), std::io::Error::last_os_error());
    }
    Ok(BindOutcome::Bound)
}

fn write_binds_list(body: &str) -> std::io::Result<()> {
    crate::statefile::write_atomic(BINDS_LIST, body)
}

fn row_is(t: &Path, s: &Path, target: &str, source: &str) -> bool {
    t.to_string_lossy() == target && s.to_string_lossy() == source
}

fn remove_record_locked(target: &str, source: &str) {
    let remaining: String = tracked_full()
        .into_iter()
        .filter(|(t, s, _)| !row_is(t, s, target, source))
        .map(|(t, s, l)| format!("{}\t{}\t{}\n", t.display(), s.display(), l))
        .collect();
    if let Err(e) = write_binds_list(&remaining) {
        eprintln!("nomount: could not roll back a failed bind record in {BINDS_LIST}: {e}");
    }
}

fn append_locked(target: &str, source: &str, orig_label: &str) -> std::io::Result<bool> {
    use std::os::unix::fs::OpenOptionsExt;
    if tracked_full().iter().any(|(t, s, _)| row_is(t, s, target, source)) {
        return Ok(false);
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(BINDS_LIST)?;
    let orig = f.metadata()?.len();
    if let Err(e) = writeln!(f, "{target}\t{source}\t{orig_label}") {
        let _ = f.set_len(orig);
        return Err(e);
    }
    Ok(true)
}

fn parse_line(l: &str) -> Option<(PathBuf, PathBuf, String)> {
    let l = l.trim();
    if l.is_empty() {
        return None;
    }
    let mut it = l.split('\t');
    let t = it.next()?;
    let s = it.next().unwrap_or("");
    let lbl = it.next().unwrap_or("");
    Some((PathBuf::from(t), PathBuf::from(s), lbl.to_string()))
}

/// Hand our real mounts to KernelSU's try-umount list, so the DenyList unmounts them
/// per app exactly as it does for a magic-mount or overlay metamodule. The injections
/// are not mounts and are unaffected; `nomount uid ksu` covers those.
pub fn register_try_umount() -> (usize, usize) {
    if !crate::ksu::available() {
        return (0, 0);
    }
    let mut done = 0;
    let mut failed = 0;
    for (target, source) in tracked() {
        // A row kept only to put a source's label back has no bind of ours to unmount.
        if matches!(recorded_here(&target, &source), Here::Nothing | Here::Foreign) {
            continue;
        }
        match crate::ksu::umount_list_add(&target, libc::MNT_DETACH as u32) {
            Ok(()) => done += 1,
            Err(e) => {
                failed += 1;
                eprintln!("nomount: {e:#}");
            }
        }
    }
    (done, failed)
}

pub fn tracked() -> Vec<(PathBuf, PathBuf)> {
    tracked_full().into_iter().map(|(t, s, _)| (t, s)).collect()
}

pub fn tracked_result() -> std::io::Result<Vec<(PathBuf, PathBuf)>> {
    match fs::read_to_string(BINDS_LIST) {
        Ok(s) => Ok(s.lines().filter_map(parse_line).map(|(t, s, _)| (t, s)).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

fn tracked_full() -> Vec<(PathBuf, PathBuf, String)> {
    fs::read_to_string(BINDS_LIST)
        .map(|s| s.lines().filter_map(parse_line).collect())
        .unwrap_or_default()
}

#[derive(Debug, PartialEq, Eq)]
enum Here {
    Nothing,
    /// The recorded bind is the top mount.
    Ours,
    /// The recorded bind is there, under another mount.
    Buried,
    /// Only other mounts are there.
    Foreign,
    Unknown,
}

fn recorded_here(target: &Path, source: &Path) -> Here {
    let Ok(body) = fs::read("/proc/self/mountinfo") else { return Here::Unknown };
    here_in(&crate::absorb::parse_mountinfo_bytes(&body), target, source)
}

fn here_in(rows: &[crate::absorb::MountRow], target: &Path, source: &Path) -> Here {
    let roots = crate::absorb::fs_roots(rows);
    let ours = |r: &&crate::absorb::MountRow| origin_of(r, &roots, source) != Origin::Other;
    let at: Vec<&crate::absorb::MountRow> = rows.iter().filter(|r| r.target == target).collect();
    match at.last() {
        None => Here::Nothing,
        Some(top) if ours(top) => Here::Ours,
        Some(_) if at.iter().any(ours) => Here::Buried,
        Some(_) => Here::Foreign,
    }
}

fn umount_target(target: &Path) -> Result<(), String> {
    let c = CString::new(target.as_os_str().as_encoded_bytes())
        .map_err(|_| "nul byte in path".to_string())?;
    if unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) } == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    // Unknown reads as "still mounted" here. Treating an unreadable mount table as proof the
    // umount worked reported success and dropped the row, leaving a real bind with nothing
    // recording it.
    if mount_state(target) == Some(false) {
        return Ok(());
    }
    Err(e.to_string())
}

pub fn umount_one(target: &Path) -> bool {
    let _lock = match Lock::acquire() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("nomount: not umounting the bind over {}: {e:#}", target.display());
            return false;
        }
    };
    if let Err(e) = umount_target(target) {
        eprintln!(
            "nomount: could not umount the bind over {} ({e}); keeping its {BINDS_LIST} row \
             and its ROM label so the next pass can retry it",
            target.display()
        );
        return false;
    }
    let rows = tracked_full();
    for (t, s, lbl) in rows.iter().filter(|(t, _, _)| t == target) {
        let _ = t;
        restore_source_label(s, lbl);
    }
    let remaining: String = rows
        .into_iter()
        .filter(|(t, _, _)| t != target)
        .map(|(t, s, l)| format!("{}\t{}\t{}\n", t.display(), s.display(), l))
        .collect();
    if let Err(e) = write_binds_list(&remaining) {
        eprintln!(
            "nomount: could not update {BINDS_LIST}: {e} - a bind may be left \
             recorded (or unrecorded) and will not be cleaned up on the next pass"
        );
    }
    true
}

pub fn teardown_all() -> bool {
    let _lock = match Lock::acquire() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("nomount: not tearing down recorded binds: {e:#}");
            return false;
        }
    };
    let list = match fs::read_to_string(BINDS_LIST) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
        Err(e) => {
            eprintln!("nomount: could not read {BINDS_LIST}: {e} - binds from the previous \
                       pass cannot be torn down");
            return false;
        }
    };
    let mut kept = String::new();
    for line in list.lines() {
        let Some((t, s, lbl)) = parse_line(line) else {
            continue;
        };
        match recorded_here(&t, &s) {
            Here::Foreign => {
                // binds.list outlives a reboot and the binds do not: after one, whatever is
                // here was put there by another module's post-fs-data.sh.
                println!(
                    "nomount: not unmounting {}: what is mounted there now is not the recorded bind",
                    t.display()
                );
                if !restore_source_label(&s, &lbl) {
                    kept.push_str(&format!("{}\t{}\t{}\n", t.display(), s.display(), lbl));
                }
                continue;
            }
            Here::Buried | Here::Unknown => {
                eprintln!(
                    "nomount: not unmounting {}: the recorded bind is not the top mount there, \
                     or the mount table could not be read; keeping its record for the next pass",
                    t.display()
                );
                kept.push_str(&format!("{}\t{}\t{}\n", t.display(), s.display(), lbl));
                continue;
            }
            Here::Nothing | Here::Ours => {}
        }
        if let Err(e) = umount_target(&t) {
            eprintln!(
                "nomount: could not umount the bind over {} ({e}); keeping its record and \
                 its ROM label - a live bind serving a file labelled adb_data_file is an \
                 avc denial and a tell",
                t.display()
            );
            kept.push_str(&format!("{}\t{}\t{}\n", t.display(), s.display(), lbl));
            continue;
        }
        if !restore_source_label(&s, &lbl) {
            kept.push_str(&format!("{}\t{}\t{}\n", t.display(), s.display(), lbl));
        }
    }
    if !kept.is_empty() {
        if let Err(e) = write_binds_list(&kept) {
            eprintln!("nomount: could not rewrite {BINDS_LIST}: {e} - a bind that is still \
                       mounted has lost its only record");
        }
        return false;
    }
    if let Err(e) = fs::remove_file(BINDS_LIST) {
        if e.kind() != std::io::ErrorKind::NotFound {
            eprintln!("nomount: could not clear {BINDS_LIST}: {e} - the next pass will \
                       retry umounts that are already done");
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mount_from_somewhere_else_is_not_ours_to_claim() {
        // /data is the fs root for 254:6, so a row's `root` field resolves against it.
        let mi = concat!(
            "20 1 254:6 / /data rw - ext4 /dev/block/dm-9 rw\n",
            "40 20 254:6 /adb/modules/mine/system/etc/hosts /system/etc/hosts rw - ext4 /dev/block/dm-9 rw\n",
            "41 20 254:6 /adb/modules/theirs/system/etc/motd /system/etc/motd rw - ext4 /dev/block/dm-9 rw\n",
        );
        let rows = crate::absorb::parse_mountinfo_bytes(mi.as_bytes());
        let roots = crate::absorb::fs_roots(&rows);
        let resolved = |t: &str| -> Option<std::path::PathBuf> {
            crate::absorb::source_of(rows.iter().rfind(|r| r.target == Path::new(t))?, &roots)
        };

        // Ours: the row at the target resolves back to the source we were going to bind.
        assert_eq!(
            resolved("/system/etc/hosts").as_deref(),
            Some(Path::new("/data/adb/modules/mine/system/etc/hosts"))
        );
        // Another module's bind at a path we also want. `mount_state` cannot tell these
        // apart -- it only asks whether SOMETHING is mounted -- and recording a row for
        // this one hands it to teardown_all to detach on the next pass.
        assert_ne!(
            resolved("/system/etc/motd").as_deref(),
            Some(Path::new("/data/adb/modules/mine/system/etc/motd"))
        );
        // Nothing mounted there at all.
        assert!(rows.iter().rfind(|r| r.target == Path::new("/system/etc/issue")).is_none());
    }

    #[test]
    fn a_binds_list_row_round_trips_through_parse_line() {
        let row = "/my_product/etc/x\t/data/adb/modules/m/my_product/etc/x\tu:object_r:adb_data_file:s0";
        let (t, s, l) = parse_line(row).expect("a full row parses");
        assert_eq!(t, PathBuf::from("/my_product/etc/x"));
        assert_eq!(s, PathBuf::from("/data/adb/modules/m/my_product/etc/x"));
        assert_eq!(l, "u:object_r:adb_data_file:s0");
        assert_eq!(format!("{}\t{}\t{}", t.display(), s.display(), l), row);

        let (t, s, l) = parse_line("/my_product/etc/x\t/data/adb/modules/m/x").unwrap();
        assert_eq!((t, s, l.as_str()), (PathBuf::from("/my_product/etc/x"),
                                        PathBuf::from("/data/adb/modules/m/x"), ""));
        let (_, s, _) = parse_line("/my_product/etc/x").unwrap();
        assert!(s.as_os_str().is_empty());
        assert!(parse_line("   ").is_none(), "a blank line is not a row");
    }

    #[test]
    fn the_rollback_matches_exactly_what_the_append_guard_skips() {
        let (t, s) = ("/my_product/etc/x", "/data/adb/modules/m/my_product/etc/x");
        assert!(row_is(Path::new(t), Path::new(s), t, s));
        assert!(row_is(Path::new(t), Path::new(s), t, s));
        assert!(!row_is(Path::new(t), Path::new("/data/adb/modules/other/x"), t, s));
        assert!(!row_is(Path::new("/my_product/etc/y"), Path::new(s), t, s));
        assert!(!row_is(Path::new("/my_product/etc/xy"), Path::new(s), t, s));
    }

    #[test]
    fn an_unrecorded_label_falls_back_to_adb_data_file() {
        assert_eq!(label_to_restore(""), "u:object_r:adb_data_file:s0");
        assert_eq!(label_to_restore("u:object_r:system_file:s0"), "u:object_r:system_file:s0");
        restore_source_label(Path::new(""), "");
    }

    #[test]
    fn teardown_unmounts_only_the_recorded_bind_on_top() {
        let src = Path::new("/data/adb/modules/A/my_product/etc/x");
        let t = Path::new("/my_product/etc/x");
        let row = |id: u32, root: &str| {
            format!("{id} 30 254:40 {root} /my_product/etc/x rw - ext4 /dev/block/dm-40 rw\n")
        };
        let data = "30 1 254:40 / /data rw - ext4 /dev/block/dm-40 rw\n";
        let rows = |extra: &str| crate::absorb::parse_mountinfo(&format!("{data}{extra}"));
        assert_eq!(here_in(&rows(""), t, src), Here::Nothing);
        assert_eq!(here_in(&rows(&row(90, "/adb/modules/A/my_product/etc/x")), t, src), Here::Ours);
        assert_eq!(here_in(&rows(&row(90, "/adb/modules/B/my_product/etc/x")), t, src), Here::Foreign);
        let stacked = row(90, "/adb/modules/A/my_product/etc/x") + &row(91, "/adb/modules/B/x");
        assert_eq!(here_in(&rows(&stacked), t, src), Here::Buried);
    }

    #[test]
    fn a_bind_whose_module_was_replaced_is_still_ours() {
        let src = Path::new("/data/adb/modules/A/my_product/etc/x");
        let origin = |root: &str| {
            let rows = crate::absorb::parse_mountinfo(&format!(
                "30 1 254:40 / /data rw - ext4 /dev/block/dm-40 rw\n\
                 90 30 254:40 {root} /my_product/etc/x rw - ext4 /dev/block/dm-40 rw\n"
            ));
            let roots = crate::absorb::fs_roots(&rows);
            origin_of(rows.last().unwrap(), &roots, src)
        };
        assert_eq!(origin("/adb/modules/A/my_product/etc/x"), Origin::Live);
        for replaced in [
            "/adb/modules/A/my_product/etc/x//deleted",
            "/adb/ksu/hot_install_trash/A.1766550000123456789/my_product/etc/x",
            "/adb/ksu/hot_install_trash/A.1/my_product/etc/x//deleted",
            "/adb/ksu/hot_install_trash.old/A.1/my_product/etc/x",
            "/adb/ksu/hot_install_trash.old/A.1/my_product/etc/x//deleted",
        ] {
            assert_eq!(origin(replaced), Origin::Replaced, "{replaced}");
        }
        for other in [
            "/adb/modules/B/my_product/etc/x//deleted",
            "/adb/ksu/hot_install_trash/B.1/my_product/etc/x",
            "/adb/ksu/hot_install_trash/A.b.1/my_product/etc/x",
            "/adb/ksu/hot_install_trash/A./my_product/etc/x",
            "/adb/ksu/hot_install_trash/A.1/my_product/etc/y",
            "/adb/ksu/hot_install_trash/A.1",
            "/adb/ksu/other/A.1/my_product/etc/x",
        ] {
            assert_eq!(origin(other), Origin::Other, "{other}");
        }
    }
}
