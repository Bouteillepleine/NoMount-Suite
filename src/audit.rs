
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::check::{slug, Check, Section, Verdict};
use crate::nm::Nm;

fn chk(name: &'static str, verdict: Verdict, evidence: String) -> Check {
    Check::new(Section::Device, slug(name), name, verdict, evidence)
}
fn pass(name: &'static str, evidence: String) -> Check {
    chk(name, Verdict::Pass, evidence)
}
fn fail(name: &'static str, evidence: String, oracle: &'static str) -> Check {
    chk(name, Verdict::Fail, evidence).oracle(oracle)
}
/// A tell the audit MEASURED. Every call site is the else-branch of a probe, so it
/// fires only on a positive hit -- which must read as attention, not as info. It stays
/// out of `open_failures()` so the exit code is unchanged; boot scripts branch on that.
/// By-design arms (the two `N_ZERO_MOUNT` ones) build their own `Verdict::Note` and are
/// deliberately not routed through here.
fn soft(name: &'static str, evidence: String, oracle: &'static str) -> Check {
    chk(name, Verdict::Warn, evidence).oracle(oracle)
}
fn na(name: &'static str, evidence: String) -> Check {
    chk(name, Verdict::NotApplicable, evidence)
}
fn unmeasured(name: &'static str, evidence: String) -> Check {
    chk(name, Verdict::Unmeasured, evidence)
}
fn reboot(name: &'static str, evidence: String, oracle: &'static str) -> Check {
    chk(name, Verdict::Reboot, evidence).oracle(oracle)
}

/// `Seccomp:` from `/proc/self/status`: 0 = no filter, 1 = strict, 2 = filter.
pub(crate) fn own_seccomp_mode() -> Option<u32> {
    seccomp_mode_from_status(&fs::read_to_string("/proc/self/status").ok()?)
}

fn seccomp_mode_from_status(status: &str) -> Option<u32> {
    status.lines().find_map(|l| l.strip_prefix("Seccomp:")).and_then(|v| v.trim().parse().ok())
}

/// One sentence naming why no uid-dropping probe can run in this process, or `None`
/// when one can. A seccomp filter survives both `fork()` and `exec()`, and Android's
/// app filter allows neither `setgroups` nor `setresuid`, so a root shell spawned by an
/// app - the manager's WebUI - cannot take on another uid by any route, its own `su`
/// included (ksud drops uid in userspace).
pub(crate) fn probe_blocked_reason() -> Option<String> {
    match own_seccomp_mode() {
        Some(mode) if mode != 0 => Some(format!(
            "This run carries an app's seccomp filter (Seccomp mode {mode}) and so cannot drop \
             uid at all: the manager's WebUI runs commands from a root shell spawned by an app, \
             which inherits that app's filter. Run `nomount check` from a terminal instead."
        )),
        _ => None,
    }
}

pub(crate) fn probe_as_uid<const N: usize>(
    uid: u32,
    probe: impl FnOnce() -> [u32; N],
) -> Result<[u32; N], ProbeFail> {
    // Ask before forking. Under an inherited app filter the child is killed by SIGSYS on
    // its first `setgroups`, which measures nothing and leaves one tombstone per probe.
    if let Some(mode) = own_seccomp_mode().filter(|m| *m != 0) {
        return Err(ProbeFail::Filtered(mode));
    }
    let width = std::mem::size_of::<[u32; N]>();
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(ProbeFail::Setup);
    }
    let (rd, wr) = (fds[0], fds[1]);
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe {
            libc::close(rd);
            libc::close(wr);
        }
        return Err(ProbeFail::Start);
    }
    if pid == 0 {
        unsafe { libc::close(rd) };
        // The child says "I could not become that uid" by exiting NOT_DROPPED and
        // writing nothing, rather than by putting u32::MAX in the first slot: a
        // probe is free to count u32::MAX of something, and in band that answer
        // was indistinguishable from the failure.
        if uid == 0 {
            unsafe { libc::_exit(EXIT_NOT_DROPPED) }
        }
        let dropped = unsafe {
            libc::getuid() == uid
                || (libc::setgroups(0, std::ptr::null()) == 0
                    && libc::setresgid(uid, uid, uid) == 0
                    && libc::setresuid(uid, uid, uid) == 0)
        };
        if !dropped {
            unsafe { libc::_exit(EXIT_NOT_DROPPED) }
        }
        let out = probe();
        unsafe {
            libc::write(wr, out.as_ptr().cast(), width);
            libc::_exit(0)
        }
    }
    unsafe { libc::close(wr) };
    let mut out = [0u32; N];
    let got = unsafe { libc::read(rd, out.as_mut_ptr().cast(), width) };
    unsafe { libc::close(rd) };
    let mut status = 0i32;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == EXIT_NOT_DROPPED {
        return Err(ProbeFail::NotDropped);
    }
    if libc::WIFSIGNALED(status) {
        return Err(ProbeFail::Killed(libc::WTERMSIG(status)));
    }
    if got != width as isize {
        return Err(ProbeFail::Silent);
    }
    Ok(out)
}

/// Exit code for "could not take on that uid". Any other non-zero exit, or a
/// signal, leaves `got` short and reads as `Silent`, which is what a child that
/// died inside the probe deserves.
const EXIT_NOT_DROPPED: libc::c_int = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeFail {
    Setup,
    Start,
    Silent,
    NotDropped,
    /// This process carries a seccomp filter, so it cannot drop uid. Carries the mode.
    Filtered(u32),
    /// The child died on a signal - SIGSYS means seccomp refused a syscall it needed.
    Killed(libc::c_int),
}

impl ProbeFail {
    fn into_check(self, name: &'static str) -> Check {
        let (evidence, meaning): (String, &'static str) = match self {
            Self::Setup => (
                "pipe() failed".into(),
                "The probe could not be set up, so this was not tested.",
            ),
            Self::Start => (
                "fork() failed".into(),
                "The probe could not be started, so this was not tested.",
            ),
            Self::Silent => (
                "probe child said nothing".into(),
                "The probe exited without answering, so this was not tested.",
            ),
            Self::NotDropped => (
                "could not drop to the hidden app's uid".into(),
                "The probe could not take on the hidden app's identity, so this was not tested.",
            ),
            Self::Filtered(mode) => (
                format!("not run: seccomp mode {mode} here, so this process cannot drop uid"),
                "This report was written by a root shell that carries an app's seccomp filter - \
                 the manager's WebUI runs commands that way. The filter survives fork and exec \
                 and allows neither setgroups nor setresuid, so no uid-dropping probe can run \
                 here and none was attempted. Run `nomount check` from a terminal, or read the \
                 report the boot pass writes: both run unfiltered and do measure this.",
            ),
            Self::Killed(sig) if sig == libc::SIGSYS => (
                "probe child killed by SIGSYS - seccomp refused a syscall it needed".into(),
                "The probe child was killed for calling a syscall its seccomp filter does not \
                 allow, so this was not tested. Taking on another uid needs setgroups and \
                 setresuid, which Android's app filter denies.",
            ),
            Self::Killed(sig) => (
                format!("probe child killed by signal {sig}"),
                "The probe child died before answering, so this was not tested.",
            ),
        };
        unmeasured(name, evidence).meaning(meaning)
    }
}

pub(crate) const N_ENGINE_LIVE: &str = "engine responding";
pub(crate) const N_ENGINE_BUILD: &str = "engine build";
pub(crate) const N_ZERO_MOUNT: &str = "zero-mount posture";
pub(crate) const N_SURFACES: &str = "kernel surfaces";
pub(crate) const N_DINO_STAT: &str = "readdir ino vs stat ino";
pub(crate) const N_INODE_BAND: &str = "injected inode band";
pub(crate) const N_SYNTH_DIR_INO: &str = "synthesized dir inode range";
pub(crate) const N_ACCEPTED: &str = "accepted rows";
pub(crate) const N_DIR_INO_COLLIDE: &str = "synthesized inode collision";
pub(crate) const N_EROFS_SHAPE: &str = "erofs directory shape";
pub(crate) const N_MAPS_DELETED: &str = "injected files in maps";
pub(crate) const N_PM_OPEN: &str = "PM-published files open for a hidden app";
pub(crate) const N_ROM_TMPFS: &str = "tmpfs over the ROM";
pub(crate) const N_FOREIGN_MOUNT: &str = "foreign mount over the ROM";
pub(crate) const N_RULE_DUMP: &str = "engine rule dump";
pub(crate) const N_XATTR_HIDDEN: &str = "xattr agrees with open for a hidden app";

#[cfg(test)]
pub(crate) const ALL_CHECK_NAMES: [&str; 16] = [
    N_ENGINE_LIVE, N_ENGINE_BUILD, N_ZERO_MOUNT, N_SURFACES, N_DINO_STAT,
    N_INODE_BAND, N_SYNTH_DIR_INO, N_DIR_INO_COLLIDE, N_EROFS_SHAPE, N_MAPS_DELETED, N_PM_OPEN,
    N_ROM_TMPFS, N_FOREIGN_MOUNT, N_RULE_DUMP, N_XATTR_HIDDEN, N_ACCEPTED,
];

#[repr(C)]
struct Dirent64Hdr {
    d_ino: u64,
    d_off: i64,
    d_reclen: u16,
    d_type: u8,
}

pub struct Entry {
    pub name: String,
    pub d_ino: u64,
}

pub fn getdents(dir: &Path) -> Option<Vec<Entry>> {
    let c = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).ok()?;
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
    if fd < 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = unsafe {
            libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len()) as isize
        };
        if n == 0 {
            break;
        }
        if n < 0 {
            unsafe { libc::close(fd) };
            return None;
        }
        let mut off = 0usize;
        while off + std::mem::size_of::<Dirent64Hdr>() <= n as usize {
            let h = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const Dirent64Hdr) };
            let reclen = h.d_reclen as usize;
            if reclen < 19 || off + reclen > n as usize {
                break;
            }
            let nstart = off + 19;
            let Some(rel) = buf[nstart..off + reclen].iter().position(|&c| c == 0) else {
                unsafe { libc::close(fd) };
                return None;
            };
            let nend = nstart + rel;
            if let Ok(name) = std::str::from_utf8(&buf[nstart..nend]) {
                if name != "." && name != ".." {
                    out.push(Entry { name: name.to_string(), d_ino: h.d_ino });
                }
            }
            off += reclen;
        }
    }
    unsafe { libc::close(fd) };
    Some(out)
}

/// The live rule set, plus the number of non-blank lines the parser could not read.
///
/// `parse_list` drops those silently, which made a listing whose grammar the engine had
/// changed come back SHORT rather than unreadable -- every rule-dependent check below then
/// took its "no live rules" branch, reported N/A, and the report read `clean` on a device
/// serving hundreds of rules. The count has to come out with the rules so the caller can
/// say so. `doctor.rs` has used `parse_list_counted` for this reason since it was added.
struct LiveRules {
    /// uid-0 Inject targets, which is what most device checks reason over.
    targets: Vec<PathBuf>,
    engine_dirs: Vec<PathBuf>,
    /// Inject targets for every uid, not just 0.
    all_inject_targets: Vec<PathBuf>,
    /// Where each uid-0 Inject target is served FROM. A check that wants to know whether
    /// the engine is actually serving a module's bytes has to compare against this; root's
    /// view of the target answers a different question, because a rule that is live but
    /// ineffective serves the stock file to root too.
    inject_sources: std::collections::HashMap<PathBuf, PathBuf>,
    /// uid-0 Inject targets marked public: served to hidden apps by design.
    public: std::collections::HashSet<PathBuf>,
    /// Non-blank lines of the engine's listing the parser could not read.
    unread: usize,
}

fn live_rules() -> Option<LiveRules> {
    let listed = Nm::new().list().ok()?;
    let (rules, unread) = crate::nm::parse_list_counted(&listed);
    let targets = rules
        .iter()
        .filter(|r| r.uid == 0 && r.kind == crate::nm::LiveKind::Inject)
        .map(|r| r.target.clone())
        .collect();
    let mut all_targets: Vec<PathBuf> = rules
        .iter()
        .filter(|r| r.kind == crate::nm::LiveKind::Inject)
        .map(|r| r.target.clone())
        .collect();
    all_targets.sort();
    all_targets.dedup();
    // Classified by what the target IS, not by the rule's kind.
    //
    // Both directory-inode checks took their subjects from VirtualDir rules alone, so an
    // Inject rule whose target is a directory - the engine serving a real directory as an
    // injected one - was never band-checked and never collision-checked as a directory.
    // lstat, not metadata: a symlink to a directory carries its own inode and belongs in
    // the file population, which is the distinction the inode checks already make.
    let mut dirs: Vec<PathBuf> = rules
        .iter()
        .filter(|r| {
            r.kind == crate::nm::LiveKind::VirtualDir
                || (r.uid == 0
                    && r.kind == crate::nm::LiveKind::Inject
                    && fs::symlink_metadata(&r.target).is_ok_and(|m| m.is_dir()))
        })
        .map(|r| r.target.clone())
        .collect();
    dirs.sort();
    dirs.dedup();
    let inject_sources = rules
        .iter()
        .filter(|r| r.uid == 0 && r.kind == crate::nm::LiveKind::Inject)
        .filter_map(|r| r.source.as_ref().map(|s| (r.target.clone(), s.clone())))
        .collect();
    let public = rules
        .iter()
        .filter(|r| r.uid == 0 && r.kind == crate::nm::LiveKind::Inject && r.public)
        .map(|r| r.target.clone())
        .collect();
    Some(LiveRules {
        targets,
        engine_dirs: dirs,
        all_inject_targets: all_targets,
        inject_sources,
        public,
        unread,
    })
}

fn parents_of(targets: &[PathBuf]) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> =
        targets.iter().filter_map(|t| t.parent().map(|p| p.to_path_buf())).collect();
    v.sort();
    v.dedup();
    v
}

fn fs_type(p: &Path) -> String {
    match crate::dirshape::fs_magic(p) {
        None => "?".into(),
        Some(crate::dirshape::EROFS_MAGIC) => "erofs".into(),
        Some(0x794C7630) => "overlay".into(),
        Some(0xF2F52010) => "f2fs".into(),
        Some(other) => format!("0x{other:x}"),
    }
}

fn on_rom_partition(p: &Path) -> bool {
    let s = p.to_string_lossy();
    crate::absorb::on_rom_path(&s)
}

fn ino_of(p: &Path) -> Option<u64> {
    fs::symlink_metadata(p).ok().map(|m| {
        use std::os::unix::fs::MetadataExt;
        m.ino()
    })
}

fn check_zero_mount() -> Check {
    let Ok(mi) = fs::read("/proc/self/mountinfo") else {
        return unmeasured(N_ZERO_MOUNT, "cannot read /proc/self/mountinfo".into())
            .meaning("Could not read the mount table, so whether any module mount is visible to apps is unknown.");
    };
    let rows = crate::absorb::parse_mountinfo_bytes(&mi);
    let roots = crate::absorb::fs_roots(&rows);
    let mut hits: Vec<(&crate::absorb::MountRow, std::path::PathBuf)> = rows
        .iter()
        .filter_map(|r| crate::absorb::source_of(r, &roots).map(|src| (r, src)))
        .filter(|(_, src)| src.starts_with("/data/adb"))
        .collect();
    // Keyed by the layer that is not ROM content: an overlay has no source the test above sees.
    hits.extend(crate::absorb::foreign_overlays(&rows));
    let (by_design, rest): (Vec<_>, Vec<_>) = hits.iter().partition(|(_, src)| {
        crate::absorb::module_dir_of(src).is_some_and(|d| crate::absorb::is_hook_framework(&d))
    });
    // Unread, it cannot tell the Suite's own binds from a mount left by choice.
    let binds = crate::bind::tracked_result();
    let known = binds.is_ok();
    let own: std::collections::HashSet<_> = binds.unwrap_or_default().into_iter().collect();
    let kept = crate::absorb::Kept::read(&rows, &roots);
    let app_files_stay = app_files_stay_mounted();
    let (app_files, rest): (Vec<_>, Vec<_>) = rest
        .into_iter()
        .partition(|(r, _)| app_files_stay && crate::absorb::is_app_apk(&r.target));
    let (mut chosen, leaked): (Vec<_>, Vec<_>) = rest.into_iter().partition(|(r, src)| {
        known && !own.contains(&(r.target.clone(), src.clone())) && kept.covers(src, &r.target)
    });
    let show = |v: &[&(&crate::absorb::MountRow, std::path::PathBuf)]| -> String {
        v.iter()
            .map(|(r, _)| r.target.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let owners_of = |v: &[&(&crate::absorb::MountRow, std::path::PathBuf)]| -> Vec<String> {
        let mut o: Vec<String> = v
            .iter()
            .filter_map(|(_, src)| crate::absorb::module_dir_of(src))
            .filter_map(|d| d.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        o.sort();
        o.dedup();
        o
    };
    let oracle = "any app can read /proc/self/mountinfo and see a module mounted over the ROM in \
                  this namespace";
    let mut chosen_why = Vec::new();
    if !chosen.is_empty() {
        chosen_why.push(format!(
            "{} module mount(s) are left alone because {}.",
            chosen.len(),
            if kept.off {
                "taking over other modules' mounts is off"
            } else {
                "absorb-skip.txt or a built-in hook path lists them"
            }
        ));
    }
    if !app_files.is_empty() {
        chosen_why.push(format!(
            "{} mount(s) over an app's own file are left alone on purpose: NoMount takes those \
             over only with engine 1.36.18 or newer.",
            app_files.len()
        ));
        chosen.extend(app_files);
    }
    chosen_why.push("Any app can see them in its own mount table.".to_string());
    let chosen_why = chosen_why.join(" ");
    if leaked.is_empty() && !chosen.is_empty() {
        let all: Vec<_> = by_design.iter().chain(&chosen).copied().collect();
        return chk(
            N_ZERO_MOUNT,
            Verdict::Note,
            format!("0 unexpected module mounts; {} left by design or by your choice: {}", all.len(), show(&all)),
        )
        .oracle(oracle)
        .meaning(chosen_why)
        .owner(owners_of(&all).join(", "));
    }
    if leaked.is_empty() {
        if by_design.is_empty() {
            return pass(N_ZERO_MOUNT, "0 module mounts in this namespace".into()).meaning(
                "Nothing the Suite or your modules do shows up in this process's mount table. (A \
                 module that replicates its bind into an app's own namespace with nsenter would \
                 not appear here - the plan section reports those.)",
            );
        }
        return chk(
            N_ZERO_MOUNT,
            Verdict::Note,
            format!(
                "0 unexpected module mounts; {} left by design (hook framework): {}",
                by_design.len(),
                show(&by_design)
            ),
        )
        .oracle(oracle)
        .meaning(format!(
            "Your hook framework keeps {} bind mount(s); the Suite leaves them alone because \
             absorbing one breaks Zygisk/Xposed. Unlike injections, your manager's \"umount \
             modules\" does take these out of a hidden app's view.",
            by_design.len()
        ))
        .owner({
            let o = owners_of(&by_design);
            if o.is_empty() {
                "a hook framework".to_string()
            } else {
                o.join(", ")
            }
        });
    }
    {
        let owners = owners_of(&leaked);
        let owner = if owners.is_empty() {
            "a mount from outside /data/adb/modules".to_string()
        } else {
            owners.join(", ")
        };
        let aliases = crate::absorb::mount_aliases(&rows);
        let deferred: Vec<&str> = leaked
            .iter()
            .filter(|(r, _)| !crate::absorb::runtime_droppable(&r.target, &aliases))
            .filter_map(|(r, _)| r.target.to_str())
            .collect();

        let tracked = crate::bind::tracked_result();
        // Match on (target, source), not on the target alone. binds.list records both, and
        // the source was being thrown away here -- so a module re-creating its own bind
        // over a my_* path the Suite also binds (the case the text below actually
        // describes) matched by path and was counted as ours. A real mount serving
        // SOMEONE ELSE'S content over the ROM, visible in every app's mountinfo, then
        // reported as "Nothing is wrong here".
        let roots = crate::absorb::fs_roots(&rows);
        let ours: std::collections::HashSet<(std::path::PathBuf, std::path::PathBuf)> = tracked
            .as_ref()
            .map(|v| v.iter().cloned().collect())
            .unwrap_or_default();
        let mine = leaked
            .iter()
            .filter(|(r, _)| {
                crate::absorb::source_of(r, &roots)
                    .is_some_and(|s| ours.contains(&(r.target.clone(), s)))
            })
            .count();
        let mut why = if let Err(e) = &tracked {
            format!(
                "{} mount(s) laid over the ROM are readable by any app in its own mount table. \
                 Which of them the Suite made itself could not be determined: {} could not be \
                 read ({e}). They serve content from {owner}. Fix that file first - until then, \
                 do not go looking in a module for a bind it may not have made.",
                leaked.len(),
                crate::bind::BINDS_LIST
            )
        } else if mine == leaked.len() {
            format!(
                "Nothing is wrong here. All {} of these mount(s) are the Suite's own: a my_* \
                 target is served by a real bind unless the `my_hookless` opt-in is set, because \
                 a leaf my_* injection can trip zygote's FD allowlist. They serve content from \
                 {owner}. They are real mounts, so an app that reads /proc/self/mountinfo sees \
                 them - worth knowing only if you are hiding from one specific app, and there \
                 your manager's \"umount modules\" for that app does take them out of its view. \
                 To have no mount at all, set /data/adb/nomount/my_hookless and reboot; the same \
                 files are then served by injection.",
                leaked.len()
            )
        } else if mine > 0 {
            format!(
                "{} mount(s) laid over the ROM are readable by any app in its own mount table. \
                 {mine} of them the Suite made itself (a my_* target is served by bind; set \
                 /data/adb/nomount/my_hookless to inject instead). The rest come from {owner}.",
                leaked.len()
            )
        } else {
            format!(
                "{} mount(s) laid over the ROM are readable by any app in its own mount table. The \
                 Suite adds none of its own - these come from {owner}.",
                leaked.len()
            )
        };
        // Target-only here on purpose: this asks "is there a recorded bind at this path",
        // not "is that bind ours" -- a my_* target cannot be taken over while Android is
        // running whoever made the mount sitting on it.
        let our_targets: std::collections::HashSet<&std::path::Path> =
            ours.iter().map(|(t, _)| t.as_path()).collect();
        let deferred: Vec<&str> = deferred
            .into_iter()
            .filter(|t| !our_targets.contains(std::path::Path::new(t)))
            .collect();
        if !deferred.is_empty() {
            why.push_str(&format!(
                " {} of them sit on a my_* partition, which cannot be taken over while Android is \
                 running - doing that has rebooted a device. Only the pre-zygote pass can take \
                 one, and that pass runs only with the my_hookless trial on \
                 (/data/adb/nomount/my_hookless), so a plain reboot does NOT clear this. The fix \
                 that always works: {owner} is re-creating it, so delete the bind from its \
                 post-fs-data.sh and injection serves the same files with no mount at all.",
                deferred.len()
            ));
        }

        if !chosen.is_empty() {
            why.push(' ');
            why.push_str(&chosen_why);
        }
        let evidence = format!("{} module mount(s) visible: {}", leaked.len(), show(&leaked));
        let c = if mine == leaked.len() {
            chk(N_ZERO_MOUNT, Verdict::Note, evidence).oracle(oracle)
        } else {
            fail(N_ZERO_MOUNT, evidence, oracle)
        };
        c.meaning(why).owner(owner)
    }
}

fn check_surfaces() -> Check {
    let mut found = Vec::new();
    let mut unread: Vec<&str> = Vec::new();
    for dir in ["/sys/kernel", "/sys/module", "/proc", "/dev"] {
        match fs::read_dir(dir) {
            Ok(rd) => {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().to_lowercase();
                    if n.contains("nomount") {
                        found.push(format!("{dir}/{n}"));
                    }
                }
            }
            Err(_) => unread.push(dir),
        }
    }
    match fs::read_to_string("/proc/filesystems") {
        Ok(f) => {
            if f.to_lowercase().contains("nomount") {
                found.push("/proc/filesystems".into());
            }
        }
        Err(_) => unread.push("/proc/filesystems"),
    }
    if found.is_empty() && !unread.is_empty() {
        return unmeasured(
            N_SURFACES,
            format!(
                "could not enumerate {} - nothing named nomount was found in the rest, but \
                 this check did not clear the surfaces it could not read",
                unread.join(", ")
            ),
        )
        .meaning(
            "Part of the kernel's public directory listing could not be read, so this is not a \
             clean result - only an incomplete one.",
        );
    }
    if found.is_empty() {
        pass(
            N_SURFACES,
            "no entry named nomount in /sys/kernel, /sys/module, /proc, /dev (names only; \
             /proc/kallsyms symbols are a separate, deliberately-uncloaked residual, \
             unreadable by app domains)"
                .into(),
        )
        .meaning("The engine has no directory entry anywhere an app can list that names it.")
    } else {
        fail(
            N_SURFACES,
            found.join(", "),
            "a named surface identifies the engine outright, with no analysis needed",
        )
        .meaning(
            "The kernel has a folder named after the engine. Anything that lists it identifies \
             your setup instantly.",
        )
        .owner("the kernel build")
    }
}

fn check_dino_matches_stat(targets: &[PathBuf]) -> Check {
    let mut eligible = 0usize;
    let mut checked = 0usize;
    let mut unread = 0usize;
    let mut bad = Vec::new();
    let mut by_parent: HashMap<PathBuf, Vec<&PathBuf>> = HashMap::new();
    for t in targets {
        if let Some(p) = t.parent() {
            by_parent.entry(p.to_path_buf()).or_default().push(t);
        }
    }
    for (parent, kids) in &by_parent {
        if fs_type(parent) == "overlay" {
            continue;
        }
        let Some(entries) = getdents(parent) else {
            unread += 1;
            continue;
        };
        for k in kids {
            let Some(name) = k.file_name().and_then(|n| n.to_str()) else { continue };
            eligible += 1;
            let Some(e) = entries.iter().find(|e| e.name == name) else {
                bad.push(format!("{} absent from getdents", k.display()));
                continue;
            };
            let Some(st) = ino_of(k) else {
                bad.push(format!("{} no longer stats", k.display()));
                continue;
            };
            checked += 1;
            if e.d_ino != st {
                bad.push(format!("{} d_ino={} st_ino={}", k.display(), e.d_ino, st));
            }
        }
    }
    if eligible == 0 {
        if unread > 0 {
            return unmeasured(
                N_DINO_STAT,
                format!("{unread} injected directory(ies) could not be listed, so nothing was compared"),
            )
            .meaning(
                "The folders holding your injected files would not open, so this was not tested.",
            );
        }
        if targets.is_empty() {
            return na(N_DINO_STAT, "no injected files to compare".into())
                .meaning("Nothing here injects a file, so there is no identity to compare.");
        }
        return na(
            N_DINO_STAT,
            "no injected file on a non-overlay filesystem to compare".into(),
        )
        .meaning(
            "Your injected files are all on overlayfs, where the ROM's own files disagree the \
             same way - so this test would prove nothing.",
        );
    }
    if bad.is_empty() && unread > 0 {
        return unmeasured(
            N_DINO_STAT,
            format!(
                "{checked}/{eligible} injected file(s) agree, but {unread} directory(ies) could \
                 not be listed and were not checked"
            ),
        )
        .meaning(format!(
            "{unread} folder(s) would not open, so they were not checked. What was read looks fine."
        ));
    }
    if bad.is_empty() {
        pass(N_DINO_STAT, format!("{checked}/{eligible} injected file(s) agree"))
            .meaning("Injected files report the same identity when listed as when inspected.")
    } else {
        fail(
            N_DINO_STAT,
            format!("{} of {eligible} eligible failed ({checked} compared): {}", bad.len(), bad.join("; ")),
            "listing a directory and stat-ing its entries separates injected files from stock",
        )
        .meaning(
            "An injected file reports one identity in a folder listing and another when \
             inspected. Comparing the two picks out the injected files.",
        )
        .owner("the kernel engine")
    }
}

fn band_evidence(groups: &[(String, u64, u64, usize)]) -> String {
    const SHOWN: usize = 10;
    let total: usize = groups.iter().map(|g| g.3).sum();
    let mut sorted: Vec<&(String, u64, u64, usize)> = groups.iter().collect();
    sorted.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| (&a.0, a.1, a.2).cmp(&(&b.0, b.1, b.2))));
    let mut by_dir: Vec<(&str, Vec<String>)> = Vec::new();
    for (dir, dev, b, n) in sorted.iter().take(SHOWN) {
        let item = format!("{n} in dev {dev} {b}M");
        match by_dir.iter_mut().find(|(d, _)| d == dir) {
            Some((_, items)) => items.push(item),
            None => by_dir.push((dir.as_str(), vec![item])),
        }
    }
    let listed: Vec<String> =
        by_dir.iter().map(|(d, items)| format!("{d}: {}", items.join(", "))).collect();
    let mut s = format!(
        "{total} injected inode(s) in {} all-ours bucket(s), no stock there - {}",
        groups.len(),
        listed.join("; ")
    );
    if groups.len() > SHOWN {
        s.push_str(&format!("; +{} more bucket(s)", groups.len() - SHOWN));
    }
    s
}

fn check_inode_band(targets: &[PathBuf], engine_dirs: &[PathBuf]) -> Check {
    const BUCKET: u64 = 1_000_000;
    let mut groups: Vec<(String, u64, u64, usize)> = Vec::new();
    let mut examined = 0usize;
    let mut unread = 0usize;
    // Synthesized directories count as subjects, not just injected files. The scan below
    // already sorts one into `ours_buckets`, but the parent set and the four-subject gate
    // were built from `targets` alone -- so a parent holding only virtual directories was
    // never opened, and the only check that looked at a synthesized directory's inode at
    // all was check_synth_dir_ino. A rule like /product/priv-app/Mms/Mms.apk is exactly
    // that shape: its own parent is the virtual dir, so /product/priv-app never qualified.
    let subjects: Vec<PathBuf> = targets.iter().chain(engine_dirs.iter()).cloned().collect();
    for parent in parents_of(&subjects) {
        let Ok(rd) = fs::read_dir(&parent) else {
            unread += 1;
            continue;
        };
        let injected: Vec<&PathBuf> =
            subjects.iter().filter(|t| t.parent() == Some(parent.as_path())).collect();
        if injected.len() < 4 {
            continue;
        }
        let injected_set: HashSet<&Path> = injected.iter().map(|t| t.as_path()).collect();
        let mut stock_buckets: HashMap<(u64, u64), usize> = HashMap::new();
        let mut ours_buckets: HashMap<(u64, u64), usize> = HashMap::new();
        for e in rd.flatten() {
            let p = e.path();
            let Some((dev, i)) = dev_ino_of(&p) else { continue };
            let b = (dev, i / BUCKET);
            if injected_set.contains(p.as_path()) || engine_dirs.contains(&p) {
                *ours_buckets.entry(b).or_default() += 1;
            } else {
                *stock_buckets.entry(b).or_default() += 1;
            }
        }
        if stock_buckets.is_empty() {
            continue;
        }
        examined += 1;
        let dir = parent.to_string_lossy().into_owned();
        for (&(dev, b), &n) in &ours_buckets {
            if !stock_buckets.contains_key(&(dev, b)) {
                groups.push((dir.clone(), dev, b, n));
            }
        }
    }
    if examined == 0 {
        if unread > 0 {
            return unmeasured(
                N_INODE_BAND,
                format!("{unread} directory(ies) could not be read, so none could be compared"),
            )
            .meaning("The folders this needed to read would not open, so this was not tested.");
        }
        return na(
            N_INODE_BAND,
            "no directory with both enough injections and a stock population to compare".into(),
        )
        .meaning(
            "Needs a folder with at least four injected files next to the ROM's own. None of \
             yours is.",
        );
    }
    if groups.is_empty() && unread > 0 {
        return unmeasured(
            N_INODE_BAND,
            format!(
                "{examined} directory(ies) clean, but {unread} could not be read and were not \
                 checked"
            ),
        )
        .meaning(format!(
            "{unread} folder(s) would not open, so they were not checked. What was read looks fine."
        ));
    }
    if groups.is_empty() {
        return pass(
            N_INODE_BAND,
            format!("{examined} directory(ies): every injected inode shares a bucket with stock"),
        )
        .meaning("Injected files sit in the same numeric range as the ROM's own files.");
    }
    soft(
        N_INODE_BAND,
        band_evidence(&groups),
        "bucket every inode in a directory and the all-ours band names the injections",
    )
    .meaning(
        "Injected files carry inode numbers from a band the ROM never uses, so grouping a \
         folder by device and inode yields all-ours buckets.",
    )
    .owner("the kernel engine")
}

/// Whether a synthesized directory's inode is isolated at either end of its stock siblings.
///
/// The question is NOT how far away it is. The oracle is one `find -type d -inum +N`, and
/// that isolates our directories whenever no stock sibling carries a higher number --
/// however close ours sits. So the test is membership of the closed interval the stock
/// population spans, with no slack at either end.
///
/// A slack was tried and is wrong. The intent was to let the one legitimate way out of the
/// interval pass: an overlay reservation takes the superblock counter's next number, which
/// outruns the stock directories beside it by however far the mount's counter has run. But
/// being counter-issued protects against a COLLISION, not against isolation -- a
/// counter-issued number is still the only thing above the local population, so the same
/// find still returns exactly it. And a slack wide enough for the counter swallowed a real
/// tell: measured on a CPH2747, stock siblings ran 2..74 while the engine's two sat at
/// 201 and 202, and `find -maxdepth 1 -type d -inum +100` returned exactly those two,
/// while `band_side` with a 4096 slack called it clean.
///
/// The predecessor of both was `ino > stock_max * 8`, one-sided and multiplicative, which
/// passed anything placed BELOW the stock range as well as the `amax + 1` fallback.
fn band_side(lo: u64, hi: u64, ino: u64) -> Option<(&'static str, u64)> {
    if lo > 0 && ino < lo {
        return Some(("below", lo - ino));
    }
    if hi > 0 && ino > hi {
        return Some(("above", ino - hi));
    }
    None
}

/// Entries of any type a stock range walk reads before it stops.
const STOCK_SCAN_CAP: usize = 20_000;

/// Walk `parent`'s subtree and record the lowest and highest STOCK directory inode per
/// device, bounded so a deep partition cannot turn this into a full scan.
///
/// The parent's DIRECT children are the wrong reference for the "above" question. Measured
/// on a CPH2747: /product/priv-app's direct stock children run 2..74, which looks like the
/// whole story, but the same overlay mount has already issued up to 200 to directories one
/// level further down. A synthesized directory at 201 is therefore the next number that
/// mount's own counter would hand to a real directory, not an outlier - while against the
/// direct children alone it reads as 127 above everything.
///
/// So "above" means above what the filesystem has actually issued. Below the lowest number
/// in play stays a tell at any depth: nothing legitimate places there.
///
/// The bool says the walk finished. One stopped at the cap read only part of the range, so
/// a number outside it is not evidence.
fn stock_dev_range(parent: &Path, engine_dirs: &[PathBuf]) -> (HashMap<u64, (u64, u64)>, bool) {
    let mut out: HashMap<u64, (u64, u64)> = HashMap::new();
    let mut queue: Vec<PathBuf> = vec![parent.to_path_buf()];
    let mut seen = 0usize;

    while let Some(dir) = queue.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            if seen >= STOCK_SCAN_CAP {
                return (out, false);
            }
            seen += 1;
            let p = e.path();
            let Ok(md) = fs::symlink_metadata(&p) else { continue };
            if !md.is_dir() {
                continue;
            }
            let (d, i) = {
                use std::os::unix::fs::MetadataExt;
                (md.dev(), md.ino())
            };
            queue.push(p.clone());
            if engine_dirs.contains(&p) {
                continue;
            }
            let ent = out.entry(d).or_insert((i, i));
            if i < ent.0 {
                ent.0 = i;
            }
            if i > ent.1 {
                ent.1 = i;
            }
        }
    }
    (out, true)
}

/// The lowest and highest stock directory inode on `dev` under `root`, descending only
/// into directories on that device, so climbing to a mount root such as `/` does not walk
/// /proc or /data. At most `limit` entries; the bool says the walk finished.
fn stock_range_on_dev(
    root: &Path,
    dev: u64,
    engine_dirs: &[PathBuf],
    limit: usize,
) -> (Option<(u64, u64)>, bool) {
    use std::os::unix::fs::MetadataExt;
    let mut range: Option<(u64, u64)> = None;
    let mut queue: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = queue.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            if seen >= limit {
                return (range, false);
            }
            seen += 1;
            let p = e.path();
            let Ok(md) = fs::symlink_metadata(&p) else { continue };
            if !md.is_dir() || md.dev() != dev {
                continue;
            }
            queue.push(p.clone());
            if engine_dirs.contains(&p) {
                continue;
            }
            let i = md.ino();
            range = Some(match range {
                None => (i, i),
                Some((lo, hi)) => (lo.min(i), hi.max(i)),
            });
        }
    }
    (range, true)
}

/// A stock range read at an ancestor, with what it takes to judge against it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AncestorRange {
    lo: u64,
    hi: u64,
    /// The walk finished: a number outside the range is outside what the mount issued.
    complete: bool,
    /// Synthesized dirs on the same device under that ancestor. Each took a number from the
    /// counter that issued the range, whichever parent it sits in.
    ours: u64,
}

fn ours_under(root: &Path, dev: u64, engine_dirs: &[PathBuf]) -> u64 {
    engine_dirs
        .iter()
        .filter(|e| e.starts_with(root) && dev_ino_of(e).map(|(d, _)| d) == Some(dev))
        .count() as u64
}

/// A synthesized directory whose parent holds no stock directory - the engine's own
/// `lib/` under `/product/priv-app/Mms` on a CPH2449 - still sits on a filesystem that has
/// issued numbers to stock directories elsewhere, and a filtered find runs over that whole
/// mount. Climb while the ancestor is on the same device, so the mount root is the last
/// one tried, and take the first stock range found, with the folder it was read under.
fn ancestor_stock_range(
    parent: &Path,
    dev: u64,
    engine_dirs: &[PathBuf],
    cache: &mut HashMap<PathBuf, Option<AncestorRange>>,
) -> Option<(PathBuf, AncestorRange)> {
    let mut cur = parent.parent();
    while let Some(a) = cur {
        if dev_ino_of(a).map(|(d, _)| d) != Some(dev) {
            return None;
        }
        let r = *cache.entry(a.to_path_buf()).or_insert_with(|| {
            let (range, complete) = stock_range_on_dev(a, dev, engine_dirs, STOCK_SCAN_CAP);
            range.map(|(lo, hi)| AncestorRange {
                lo,
                hi,
                complete,
                ours: ours_under(a, dev, engine_dirs),
            })
        });
        if let Some(r) = r {
            return Some((a.to_path_buf(), r));
        }
        cur = a.parent();
    }
    None
}

fn check_synth_dir_ino(targets: &[PathBuf], engine_dirs: &[PathBuf]) -> Check {
    let mut outliers = Vec::new();
    let mut unranged = Vec::new();
    let mut capped = Vec::new();
    let mut examined = 0usize;
    let mut unread = 0usize;
    let mut ancestors: HashMap<PathBuf, Option<AncestorRange>> = HashMap::new();
    let subjects: Vec<PathBuf> =
        targets.iter().chain(engine_dirs.iter()).cloned().collect();
    // Not gated on fs_type == "overlay" any more.
    //
    // It used to be, and that is why `nomount check` reported nothing while
    // `find /product/priv-app -maxdepth 1 -type d -inum +1000` on a CPH2747 returned
    // exactly the two injected directories: /product is erofs, so every parent was
    // skipped and the check answered NotApplicable. Nothing in the test below is
    // overlay-specific -- it compares a synthesized directory's inode against the
    // largest STOCK directory inode in the same parent on the same device, which any
    // filesystem can answer.
    for parent in parents_of(&subjects) {
        let Ok(rd) = fs::read_dir(&parent) else {
            unread += 1;
            continue;
        };
        let mut stock_max: HashMap<u64, u64> = HashMap::new();
        let mut stock_min: HashMap<u64, u64> = HashMap::new();
        let mut dirs = Vec::new();
        for e in rd.flatten() {
            let p = e.path();
            // is_dir and the inode must come from the SAME lstat. p.is_dir() follows
            // symlinks while ino_of() does not, so a symlink-to-directory was admitted
            // to the directory population carrying its own inode - and inside an overlay
            // a non-directory gets pseudo_dev plus the raw lower inode, which is orders
            // of magnitude above the merged-directory band and neutralises the threshold.
            let Ok(md) = fs::symlink_metadata(&p) else { continue };
            if !md.is_dir() {
                continue;
            }
            let (d, i) = {
                use std::os::unix::fs::MetadataExt;
                (md.dev(), md.ino())
            };
            if engine_dirs.contains(&p) {
                dirs.push((p, d, i));
            } else {
                let cur = stock_max.entry(d).or_insert(0);
                if i > *cur {
                    *cur = i;
                }
                let lo = stock_min.entry(d).or_insert(i);
                if i < *lo {
                    *lo = i;
                }
            }
        }
        // A parent with no stock folder beside ours still has to be compared, or said not
        // to be: skipping it read as "you have none" or as a PASS that never looked.
        if dirs.is_empty() {
            continue;
        }
        // What the filesystem has issued, from the subtree, not just the direct children.
        let (subtree, subtree_complete) = stock_dev_range(&parent, engine_dirs);
        // Each directory we placed on this dev legitimately consumes one number from the
        // mount's counter, so being that many above what stock shows is still consistent
        // with counter issuance rather than evidence of anything.
        let mut ours_per_dev: HashMap<u64, u64> = HashMap::new();
        for (_, d, _) in &dirs {
            *ours_per_dev.entry(*d).or_insert(0) += 1;
        }
        let mut ranged = false;
        for (p, d, i) in dirs {
            let own = ours_per_dev.get(&d).copied().unwrap_or(0);
            let mut read = parent.clone();
            let (lo, sm, complete, slack) = match (stock_max.get(&d), subtree.get(&d)) {
                (Some(&sm), _) => {
                    (stock_min.get(&d).copied().unwrap_or(0), sm, subtree_complete, own)
                }
                (None, Some(&(a, b))) => (a, b, subtree_complete, own),
                (None, None) => {
                    match ancestor_stock_range(&parent, d, engine_dirs, &mut ancestors) {
                        Some((folder, r)) => {
                            read = folder;
                            (r.lo, r.hi, r.complete, r.ours)
                        }
                        None => {
                            unranged.push(format!("{} dev {d}", p.display()));
                            continue;
                        }
                    }
                }
            };
            // Prefer the subtree's range where it is wider than the direct children's: an
            // overlay counter interleaves the numbers of directories further down, so the
            // next one it would issue sits above the siblings and is not a tell.
            let (dev_lo, dev_hi) = subtree.get(&d).copied().unwrap_or((lo, sm));
            let lo = lo.min(if dev_lo > 0 { dev_lo } else { lo });
            let hi = sm.max(dev_hi).saturating_add(slack);
            match band_side(lo, hi, i) {
                None => ranged = true,
                // Outside a range the walk did not finish is outside what was read, not
                // outside what the mount issued.
                Some(_) if !complete => capped.push(format!("{} ino={i} dev {d}", p.display())),
                Some((side, dist)) => {
                    ranged = true;
                    outliers.push(format!(
                        "{} ino={i} is {dist} {side} every stock directory under {} \
                         ({lo}..{hi}), so one filtered find returns it alone",
                        p.display(),
                        read.display()
                    ));
                }
            }
        }
        if ranged {
            examined += 1;
        }
    }
    synth_dir_verdict(examined, unread, &outliers, &unranged, &capped)
}

fn synth_dir_verdict(
    examined: usize,
    unread: usize,
    outliers: &[String],
    unranged: &[String],
    capped: &[String],
) -> Check {
    const SHOWN: usize = 5;
    let list = |v: &[String]| {
        let mut s = v.iter().take(SHOWN).cloned().collect::<Vec<_>>().join(", ");
        if v.len() > SHOWN {
            s.push_str(&format!(", +{} more", v.len() - SHOWN));
        }
        s
    };
    let unranged_meaning = |k: usize| {
        format!(
            "{k} folder(s) the Suite created have no stock folder anywhere on their filesystem, \
             so there was no stock range to compare them with and they were not checked."
        )
    };
    let capped_meaning = |k: usize| {
        format!(
            "{k} folder(s) the Suite created sit outside the part of their filesystem the check \
             read before its {STOCK_SCAN_CAP}-entry limit, so they could not be judged."
        )
    };
    if examined == 0 {
        if unread > 0 {
            return unmeasured(
                N_SYNTH_DIR_INO,
                format!("{unread} parent directory(ies) could not be read"),
            )
            .meaning("The folders this needed to read would not open, so this was not tested.");
        }
        if !unranged.is_empty() || !capped.is_empty() {
            let mut evidence = Vec::new();
            let mut why = Vec::new();
            if !unranged.is_empty() {
                evidence.push(format!(
                    "{} synthesized dir(s) with no stock dir on their filesystem, so none \
                     could be compared: {}",
                    unranged.len(),
                    list(unranged)
                ));
                why.push(unranged_meaning(unranged.len()));
            }
            if !capped.is_empty() {
                evidence.push(format!(
                    "{} synthesized dir(s) outside a stock range read only up to {STOCK_SCAN_CAP} \
                     entries: {}",
                    capped.len(),
                    list(capped)
                ));
                why.push(capped_meaning(capped.len()));
            }
            return unmeasured(N_SYNTH_DIR_INO, evidence.join("; "))
                .meaning(format!("{} This was not tested.", why.join(" ")));
        }
        return na(
            N_SYNTH_DIR_INO,
            "no directory the engine synthesized beside a stock one to compare it with".into(),
        )
        .meaning(
            "This one needs a folder the Suite created sitting beside stock folders on the same \
             device, and you have none.",
        );
    }
    if outliers.is_empty() && (unread > 0 || !unranged.is_empty() || !capped.is_empty()) {
        let mut skipped = Vec::new();
        let mut why = Vec::new();
        if unread > 0 {
            skipped.push(format!("{unread} could not be read"));
            why.push(format!("{unread} folder(s) would not open, so they were not checked."));
        }
        if !unranged.is_empty() {
            skipped.push(format!(
                "{} synthesized dir(s) had no stock dir on their filesystem to compare with ({})",
                unranged.len(),
                list(unranged)
            ));
            why.push(unranged_meaning(unranged.len()));
        }
        if !capped.is_empty() {
            skipped.push(format!(
                "{} synthesized dir(s) sat outside a stock range read only up to \
                 {STOCK_SCAN_CAP} entries ({})",
                capped.len(),
                list(capped)
            ));
            why.push(capped_meaning(capped.len()));
        }
        return unmeasured(
            N_SYNTH_DIR_INO,
            format!(
                "{examined} parent(s) clean, but {} and were not checked",
                skipped.join(" and ")
            ),
        )
        .meaning(format!("{} What was read looks fine.", why.join(" ")));
    }
    if outliers.is_empty() {
        pass(
            N_SYNTH_DIR_INO,
            format!("{examined} parent(s): synthesized inodes sit inside the stock range"),
        )
        .meaning("Folders the Suite creates carry identity numbers the ROM could plausibly issue.")
    } else {
        soft(
            N_SYNTH_DIR_INO,
            outliers.join("; "),
            "`find <mount> -type d -inum +N` (or `-inum -N`) returns exactly the synthesized \
             directories",
        )
        .meaning(
            "Folders the Suite created carry inode numbers far outside the ROM's range, so one \
             filtered find returns exactly them.",
        )
        .owner("the kernel engine")
    }
}

fn dev_ino_of(p: &Path) -> Option<(u64, u64)> {
    fs::symlink_metadata(p).ok().map(|m| {
        use std::os::unix::fs::MetadataExt;
        (m.dev(), m.ino())
    })
}

fn hard_linked(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(p).map(|m| m.nlink() > 1).unwrap_or(false)
}

fn check_dir_ino_collision(targets: &[PathBuf], engine_dirs: &[PathBuf]) -> Check {
    let mut ours: HashMap<(u64, u64), PathBuf> = HashMap::new();
    let mut roots: Vec<PathBuf> = Vec::new();
    for (dir, is_dir_subject) in engine_dirs
        .iter()
        .map(|d| (d, true))
        .chain(targets.iter().map(|t| (t, false)))
    {
        if !on_rom_partition(dir) {
            continue;
        }
        let mut p = dir.as_path();
        while let Some(up) = p.parent() {
            if up.parent().is_none() {
                break;
            }
            p = up;
        }
        if !roots.iter().any(|r| r == Path::new(p)) {
            roots.push(p.to_path_buf());
        }
        // A synthesized directory's inode is always the engine's own, so it is always a subject.
        // A file target's is not: while a rule is live but unserved the path still reports the
        // STOCK inode, and a ROM that hardlinks that file has a second legitimate name for it.
        // Counting those as "the engine created this" reported the ROM's own hardlinks as the
        // engine's collisions. Directories are excluded from the test because every directory
        // has nlink >= 2 by construction.
        if !is_dir_subject && hard_linked(dir) {
            continue;
        }
        if let Some(k) = dev_ino_of(dir) {
            ours.entry(k).or_insert_with(|| dir.to_path_buf());
        }
    }
    if ours.is_empty() {
        return na(N_DIR_INO_COLLIDE, "the engine synthesized nothing".into())
            .meaning("Nothing here creates a file or folder that the ROM does not already have.");
    }

    const MAX_DIRS: usize = 20_000;
    let mut seen = 0usize;
    let mut unread = 0usize;
    let mut hits: Vec<String> = Vec::new();
    let mut stack: Vec<PathBuf> = roots;
    while let Some(dir) = stack.pop() {
        if seen >= MAX_DIRS {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            unread += 1;
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = fs::symlink_metadata(&p) else {
                unread += 1;
                continue;
            };
            let k = {
                use std::os::unix::fs::MetadataExt;
                (md.dev(), md.ino())
            };
            if let Some(mine) = ours.get(&k) {
                if *mine != p {
                    hits.push(format!("{} == {} (dev {} ino {})", mine.display(), p.display(), k.0, k.1));
                }
            }
            if !md.is_dir() {
                continue;
            }
            seen += 1;
            stack.push(p);
            if seen >= MAX_DIRS {
                break;
            }
        }
    }

    if !hits.is_empty() {
        hits.sort();
        hits.dedup();
        return soft(
            N_DIR_INO_COLLIDE,
            format!("{} entr(ies) the engine created share an inode with a real one: {}",
                    hits.len(), hits.join("; ")),
            "two names on one filesystem cannot share (st_dev, st_ino) unless they are the same \
             file -- an app groups a ROM partition's entries by that pair and every unexpected \
             group is something this engine invented. Placement needs the partition's own \
             highest inode to sit above; where the engine cannot read that it derives a range \
             from the nearest real ancestor instead, and a range narrower than the number of \
             entries a module synthesizes collides by birthday alone",
        )
        .meaning(
            "Something the Suite created reports the same identity number as a real ROM file or \
             folder. Nothing on a real device does that, so one scan of the partition finds what \
             the Suite invented.",
        )
        .owner("the kernel engine")
    }
    if seen >= MAX_DIRS {
        return unmeasured(
            N_DIR_INO_COLLIDE,
            format!("walked {seen} directory(ies) and stopped at the cap without a conclusion"),
        )
        .meaning("The partition was too large to scan fully, so this was not settled.");
    }
    // Read nothing at all: the walk settled nothing and must not read as a clean result. A few
    // unreadable entries in an otherwise complete walk are not that -- they narrow coverage, so
    // they are reported in the evidence rather than turned into a verdict of their own.
    if seen == 0 {
        return unmeasured(
            N_DIR_INO_COLLIDE,
            format!("no directory under the partition(s) could be read ({unread} refused)"),
        )
        .meaning("Nothing could be opened to compare against, so this was not settled.");
    }
    let scope = if unread == 0 {
        format!("every name under {seen} director(ies)")
    } else {
        format!("{seen} director(ies), {unread} entr(ies) that would not open excepted")
    };
    pass(
        N_DIR_INO_COLLIDE,
        format!("{} entr(ies) the engine synthesized checked against {scope} \
                 on the same partition(s); no shared inode",
                ours.len()),
    )
    .meaning(
        "Every file and folder the Suite created has an identity number of its own, like a real \
         one.",
    )
}

fn check_erofs_dir_shape(targets: &[PathBuf]) -> Check {
    let (mut ok, mut bad) = (0usize, Vec::new());
    let mut unread = 0usize;
    for parent in parents_of(targets) {
        if fs_type(&parent) != "erofs" {
            continue;
        }
        let Ok(md) = fs::metadata(&parent) else {
            unread += 1;
            continue;
        };
        let size = md.len();
        if size == 0 || size >= 4096 {
            continue;
        }
        let Some(model) = crate::dirshape::erofs_model(&parent) else {
            unread += 1;
            continue;
        };
        if model == size {
            ok += 1;
        } else {
            bad.push(format!("{} size={size} model={model}", parent.display()));
        }
    }
    if bad.is_empty() && unread > 0 {
        return unmeasured(
            N_EROFS_SHAPE,
            format!("{ok} erofs parent(s) match the dirent model; {unread} could not be read"),
        )
        .meaning(format!(
            "{unread} folder(s) would not open, so they were not checked. What was read looks \
             fine."
        ));
    }
    if ok == 0 && bad.is_empty() {
        return na(
            N_EROFS_SHAPE,
            "no single-block erofs parent among the injected paths".into(),
        )
        .meaning(
            "Needs a small folder on an erofs ROM, where folder size is a fixed formula over its \
             contents. None of yours is both.",
        );
    }
    if bad.is_empty() {
        pass(N_EROFS_SHAPE, format!("{ok} erofs parent(s) match the dirent model"))
            .meaning(
                "Folders holding injected files still report the size their contents imply - no \
                 arithmetic trace. Folders holding only hidden files are not examined here.",
            )
    } else {
        soft(
            N_EROFS_SHAPE,
            bad.join("; "),
            "st_size stops matching the listing, so a stat plus a getdents64 shows a name was \
             added or hidden",
        )
        .meaning(
            "A folder's size no longer matches its contents, which shows a name was added or \
             hidden. Reading it needs a purpose-built detector.",
        )
        .owner("the kernel engine")
    }
}

pub(crate) fn maps_pathname(rest: &str) -> Option<&str> {
    let mut s = rest;
    for _ in 0..5 {
        s = s.trim_start();
        s = &s[s.find(char::is_whitespace)?..];
    }
    let p = s.trim_start();
    (!p.is_empty()).then_some(p)
}

/// The `dev` and `inode` columns of a /proc/<pid>/maps row, which
/// `maps_pathname` skips over.
fn maps_dev_ino(rest: &str) -> Option<(&str, u64)> {
    let mut it = rest.split_whitespace();
    it.next()?; // address range
    it.next()?; // perms
    it.next()?; // offset
    let dev = it.next()?;
    Some((dev, it.next()?.parse::<u64>().ok()?))
}

/// A device number the way /proc/<pid>/maps prints it.
fn dev_text(dev: u64) -> String {
    format!("{:02x}:{:02x}", libc::major(dev), libc::minor(dev))
}

/// The device this process's own maps shows for `path` once mapped.
fn mapped_dev(path: &Path) -> Option<String> {
    use std::os::fd::AsRawFd;
    let f = fs::File::open(path).ok()?;
    let len = 4096;
    let p = unsafe {
        libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ, libc::MAP_PRIVATE, f.as_raw_fd(), 0)
    };
    if p == libc::MAP_FAILED {
        return None;
    }
    let start = format!("{:x}-", p as usize);
    let dev = fs::read_to_string("/proc/self/maps").ok().and_then(|m| {
        let row = m.lines().find(|l| l.trim_start_matches('0').starts_with(&start))?;
        Some(maps_dev_ino(row)?.0.to_string())
    });
    unsafe { libc::munmap(p, len) };
    dev
}

/// Does a stock file beside `path`, on the same mount, map with another device than stat()
/// gives it? False when there is none to compare with.
fn stock_sibling_maps_elsewhere(path: &Path, ours: &HashSet<&Path>) -> bool {
    use std::os::unix::fs::MetadataExt;
    let (Some(dir), Ok(me)) = (path.parent(), fs::metadata(path)) else { return false };
    let Ok(rd) = fs::read_dir(dir) else { return false };
    rd.filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| !ours.contains(p.as_path()))
        .filter_map(|p| fs::symlink_metadata(&p).ok().map(|m| (p, m)))
        .filter(|(_, m)| m.is_file() && m.len() > 0 && m.dev() == me.dev())
        .take(4)
        .any(|(p, m)| mapped_dev(&p).is_some_and(|d| d != dev_text(m.dev())))
}

/// `root_served`: the targets root itself is served (uid-0 rules). A uid-scoped rule is
/// legitimately stock for root, so comparing its maps inode with root's stat() was a FAIL
/// for the engine working as designed.
fn check_maps_not_deleted(targets: &[PathBuf], root_served: &[PathBuf]) -> Check {
    if targets.is_empty() {
        return na(N_MAPS_DELETED, "no live rules".into())
            .meaning("Nothing is being injected yet, so no process can have one mapped.");
    }
    let want: HashSet<&Path> = targets.iter().map(PathBuf::as_path).collect();
    let root_view: HashSet<&Path> = root_served.iter().map(PathBuf::as_path).collect();
    let Ok(rd) = fs::read_dir("/proc") else {
        return unmeasured(N_MAPS_DELETED, "cannot read /proc".into())
            .meaning("The process list could not be read, so this was not tested.");
    };
    let mut hits: Vec<String> = Vec::new();
    // The bare paths behind `hits`, so dedupe and the pending-reboot test below compare
    // whole paths. Prefix-matching a "<path> (pid N)" string let one path stand in for
    // another that merely extends it, which downgraded a real FAIL to "reboot to finish".
    let mut hit_paths: Vec<String> = Vec::new();
    let mut ino_leaks: Vec<String> = Vec::new();
    let mut own_dev: Vec<String> = Vec::new();
    let mut scanned = 0u32;
    let mut unread = 0u32;
    let mut mappers = 0u32;
    for e in rd.filter_map(Result::ok) {
        let pid = e.file_name().to_string_lossy().into_owned();
        if !pid.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let maps = match fs::read_to_string(format!("/proc/{pid}/maps")) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                unread += 1;
                continue;
            }
        };
        scanned += 1;
        let mut maps_one = false;
        for line in maps.lines() {
            let (rest, deleted) = match line.strip_suffix(" (deleted)") {
                Some(r) => (r, true),
                None => (line, false),
            };
            let Some(path) = maps_pathname(rest) else { continue };
            if !want.contains(Path::new(path)) {
                continue;
            }
            maps_one = true;
            if deleted && !hit_paths.iter().any(|h| h == path) {
                hit_paths.push(path.to_string());
                hits.push(format!("{path} (pid {pid})"));
            }
            // An app reads its OWN maps with no permission at all, so the dev:ino there has to
            // be what a stock file shows. A `(deleted)` row is the pending-reboot case handled
            // below, so it is left out of this compare.
            if !deleted && root_view.contains(Path::new(path)) {
                if let (Some((mdev, mino)), Ok(md)) = (maps_dev_ino(rest), fs::metadata(path)) {
                    use std::os::unix::fs::MetadataExt;
                    if mdev == dev_text(md.dev()) && !own_dev.iter().any(|p| p == path) {
                        own_dev.push(path.to_string());
                    }
                    if mino != 0
                        && mino != md.ino()
                        && !ino_leaks.iter().any(|h| h.starts_with(path))
                    {
                        ino_leaks.push(format!(
                            "{path} (pid {pid}, maps ino {mino} vs stat {})",
                            md.ino()
                        ));
                    }
                }
            }
        }
        if maps_one {
            mappers += 1;
        }
    }
    if !ino_leaks.is_empty() {
        let shown = ino_leaks.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
        return fail(
            N_MAPS_DELETED,
            format!(
                "{} mapped injected file(s) report a different inode in /proc/<pid>/maps than \
                 stat() does: {shown}",
                ino_leaks.len()
            ),
            "an app reads its own /proc/self/maps and compares the inode there with stat() of \
             the same path - no permission needed",
        )
        .meaning(
            "A mapping reports another inode than stat() does for the same path. On the engine \
             module the maps spoof had no free note for it; it logs that table pressure once.",
        )
        .owner("the kernel engine");
    }
    // Before 6.8 a stock file on overlayfs maps with its lower filesystem's device, and
    // stat() answers with the overlay's. The show_map_vma() hunk gives a served file the same
    // split; without it the served file shows the overlay's device in both.
    let wrong_dev: Vec<&str> = own_dev
        .iter()
        .map(String::as_str)
        .filter(|p| stock_sibling_maps_elsewhere(Path::new(p), &want))
        .take(4)
        .collect();
    if !wrong_dev.is_empty() {
        return fail(
            N_MAPS_DELETED,
            format!(
                "mapped injected file(s) show the overlay's own device in /proc/<pid>/maps, \
                 where a stock file beside them does not: {}",
                wrong_dev.join(", ")
            ),
            "an app compares the device in its own /proc/self/maps with stat() of the same path, \
             and with a stock file in the same directory - no permission needed",
        )
        .meaning(
            "On a built-in engine the kernel was built without the show_map_vma() hunk of the \
             integration patch: rebuild it with the patch applied. On the engine module the \
             maps guard is off or had no free note.",
        )
        .owner("the kernel engine");
    }
    if hits.is_empty() {
        if scanned == 0 {
            return unmeasured(
                N_MAPS_DELETED,
                format!("{unread} process(es), none would yield its memory map"),
            )
            .meaning("No process would show its memory map, so this was not tested.");
        }
        if unread > 0 {
            return unmeasured(
                N_MAPS_DELETED,
                format!(
                    "{scanned} process(es) clean, but {unread} would not yield a map -- \
                     not a complete answer"
                ),
            )
            .meaning("Some processes could not be read, so a clean result is not proven.");
        }
        if mappers == 0 {
            // Measured, and there is nothing the tell could attach to: it is an injected
            // file reading as deleted in a map, and no process maps one. Unmeasured would
            // be wrong -- the scan succeeded -- and it is the only verdict Tally::complete()
            // counts, so every report between a reboot and the first app launch would read
            // "not fully measured" over a check that has nothing to be wrong about.
            return chk(
                N_MAPS_DELETED,
                Verdict::Note,
                format!(
                    "{scanned} process(es) scanned, none maps an injected file yet -- nothing \
                     can read as deleted while nothing is mapped"
                ),
            )
            .meaning(
                "This looks for an injected file that reads as deleted in a process's memory \
                 map. No process maps one yet, which is the normal state until you have used \
                 the apps your modules change, so there is nothing here that could be wrong. \
                 It becomes a measured pass once one is mapped.",
            );
        }
        return pass(
            N_MAPS_DELETED,
            format!(
                "{mappers} of {scanned} process(es) map an injected file, none of them as deleted"
            ),
        )
        .meaning(
            "No running app shows an injected file as deleted in its own memory map - something \
             any app can read about itself.",
        );
    }
    let shown = hits.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    let pending = match crate::pmcache::pending() {
        Ok(v) => v,
        Err(e) => {
            return unmeasured(
                N_MAPS_DELETED,
                format!(
                    "{} injected file(s) mapped as deleted: {shown} - but the reboot-required \
                     list could not be read ({e}), so whether a reboot settles this is unknown",
                    hits.len()
                ),
            )
            .meaning(
                "Some open files still point at their pre-change contents. That is normal right \
                 after a rule change and a reboot clears it - but the list that would confirm \
                 that could not be read, so this was not settled either way.",
            );
        }
    };
    let remapped = crate::pmcache::remapped();
    if hit_paths
        .iter()
        .all(|h| remapped.contains(h) || pending.iter().any(|p| p.to_string_lossy() == h.as_str()))
    {
        return reboot(
            N_MAPS_DELETED,
            format!("{} injected file(s) mapped as deleted: {shown} -- pending reboot after a rule change", hits.len()),
            "still readable until the reboot: any app can see which of its files are injected",
        )
        .meaning(format!(
            "You changed a rule over {} file(s) that were already open. A reboot finishes it - \
             nothing else is needed.",
            hits.len()
        ))
        .owner("a rule change made since boot");
    }
    {
        fail(
            N_MAPS_DELETED,
            format!("{} injected file(s) mapped as deleted: {shown}", hits.len()),
            "any app can read its own /proc/self/maps and see which of its files are injected",
        )
        .meaning(format!(
            "{} injected file(s) show as deleted in a running app's own memory map. Any app can \
             read that about itself, and it names which files were swapped. Reboot; if it comes \
             back with no rule changed since, it is an engine fault.",
            hits.len()
        ))
        .owner("the kernel engine")
    }
}

fn hidden_uid_label(appid: u32, redact: bool) -> String {
    if redact {
        "a hidden app".to_string()
    } else {
        format!("uid {appid} (hidden)")
    }
}

fn no_hidden_app() -> &'static str {
    if crate::blocklist::read_for_report().is_ok_and(|v| !v.is_empty()) {
        "Your hide list has apps on it, but the engine is hiding none of them, so there is \
         nothing to test here."
    } else {
        "You have not hidden any apps yet, so there is nothing to test here. Hide one and this \
         check starts running."
    }
}

fn size_and_ends(mut f: fs::File) -> Option<(u64, Vec<u8>)> {
    use std::io::{Read, Seek, SeekFrom};
    const END: u64 = 4096;
    let len = f.metadata().ok()?.len();
    let mut bytes = Vec::new();
    (&mut f).take(END).read_to_end(&mut bytes).ok()?;
    if len > END {
        f.seek(SeekFrom::Start(len.saturating_sub(END).max(END))).ok()?;
        f.take(END).read_to_end(&mut bytes).ok()?;
    }
    Some((len, bytes))
}

/// Length plus a hash of the bytes: all of them up to 8 MiB, else 4 KiB at 256 even offsets
/// and the tail. Ends alone pass a same-size patch in the middle of a .so as identical.
fn fingerprint(mut f: fs::File) -> Option<(u64, u64)> {
    use std::hash::Hasher;
    use std::io::{Read, Seek, SeekFrom};
    const WHOLE: u64 = 8 << 20;
    const CHUNK: u64 = 4096;
    const SAMPLES: u64 = 256;
    let m = f.metadata().ok()?;
    if !m.is_file() {
        return None;
    }
    let len = m.len();
    let mut h = std::hash::DefaultHasher::new();
    if len <= WHOLE {
        let mut buf = vec![0u8; 64 << 10];
        loop {
            let n = f.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            h.write(&buf[..n]);
        }
    } else {
        let mut buf = vec![0u8; CHUNK as usize];
        let step = (len - CHUNK) / SAMPLES;
        for i in 0..=SAMPLES {
            let off = if i == SAMPLES { len - CHUNK } else { i * step };
            f.seek(SeekFrom::Start(off)).ok()?;
            f.read_exact(&mut buf).ok()?;
            h.write(&buf);
        }
    }
    Some((len, h.finish()))
}

fn check_pm_apks_open_when_hidden(
    targets: &[PathBuf],
    sources: &std::collections::HashMap<PathBuf, PathBuf>,
) -> Check {
    const NAME: &str = N_PM_OPEN;
    let apks: Vec<&PathBuf> = targets.iter().filter(|t| crate::pmcache::is_pm_published(t)).collect();
    if apks.is_empty() {
        return na(NAME, "no PM-published rules live".into())
            .meaning("No module replaces an app Android has registered, so a hidden app has nothing to be \
             denied.");
    }
    let Ok(blocked) = Nm::new().uid_list_live() else {
        return unmeasured(
            NAME,
            "the engine would not list the per-UID hide set".into(),
        )
        .meaning("Not tested - the hide list could not be read.");
    };
    let blocked: Vec<u32> = blocked
        .into_iter()
        .filter(|u| crate::blocklist::appid(*u) >= crate::blocklist::FIRST_APP_APPID)
        .collect();
    let Some(&appid) = blocked.first() else {
        return na(NAME, format!("{} PM-published file rule(s), but no app is hidden", apks.len()))
            .meaning(no_hidden_app());
    };
    // Read the rule's SOURCE, not root's view of the target.
    //
    // `ours` used to be the target opened as root, and the child's read was compared
    // against that -- so a rule that is live but ineffective, where the engine holds it
    // and serves the ROM's original to EVERY caller, matched and passed. The text then
    // claimed the app "gets a file whose first and last 4 KiB match your module's" on the
    // strength of having matched root's copy, which this check never established was the
    // module's. Comparing against the file the rule names answers the question asked.
    let readable: Vec<(&PathBuf, (u64, Vec<u8>))> = apks
        .iter()
        .filter_map(|p| {
            let src = sources.get(p.as_path())?;
            fs::File::open(src).ok().and_then(size_and_ends).map(|s| (*p, s))
        })
        .collect();
    if readable.is_empty() {
        return unmeasured(
            NAME,
            format!(
                "{} PM-published file rule(s), none whose source could be read as root",
                apks.len()
            ),
        )
        .meaning(
            "None of the files these rules serve FROM could be opened even as root, so there \
             was nothing to compare the app's read against and the question could not be put.",
        );
    }

    let counts = probe_as_uid(appid, || {
        let (mut denied, mut mismatched, mut other) = (0u32, 0u32, 0u32);
        for (p, ours) in &readable {
            match fs::File::open(p.as_path()) {
                Ok(f) => match size_and_ends(f) {
                    Some(theirs) if theirs != *ours => mismatched += 1,
                    Some(_) => {}
                    None => other += 1,
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => denied += 1,
                Err(_) => other += 1,
            }
        }
        [denied, mismatched, other]
    });
    let [denied, mismatched, other] = match counts {
        Ok(c) => c,
        Err(e) => return e.into_check(NAME),
    };
    let tested = readable.len().saturating_sub(other as usize);
    let who = hidden_uid_label(appid, crate::blocklist::redact_hide_list());
    if denied == 0 && mismatched == 0 && other > 0 {
        return unmeasured(
            NAME,
            format!(
                "{who}: {tested} of {} PM-published rule target(s) answered; {other} failed to \
                 open for a reason other than ENOENT (a mode or a path component, not hiding)",
                readable.len()
            ),
        )
        .meaning(
            "Some published files could not be tested - they refused the app for a reason that \
             has nothing to do with hiding - so this is an incomplete result, not a clean one.",
        );
    }
    // A rule whose source root cannot open is the stale-serve case (a module removed without
    // a reload), so it must not drop out of the denominator of a PASS.
    let unreadable = apks.len() - readable.len();
    if denied == 0 && mismatched == 0 && unreadable > 0 {
        return unmeasured(
            NAME,
            format!(
                "{who} opened all {tested} it could be tested on, but {unreadable} of {} \
                 PM-published rule(s) have a source root cannot open",
                apks.len()
            ),
        )
        .meaning(
            "Some rules serve from a file that no longer opens even as root - usually a module \
             removed or updated without a reload - so they could not be compared, and this is \
             an incomplete result, not a clean one.",
        );
    }
    if denied == 0 && mismatched == 0 {
        return pass(
            NAME,
            format!(
                "{who} opened all {tested} PM-published rule target(s): same size, first and \
                 last 4 KiB as the file each rule serves from"
            ),
        )
        .meaning(
            "A hidden app can still open every file Android told it about, and gets a file of \
             the same size whose first and last 4 KiB match the module's own copy -- compared \
             against the file the rule names, not against what root happens to see at that \
             path. This is what stops hiding from crashing apps.",
        );
    }
    if denied == 0 {
        return fail(
            NAME,
            format!(
                "{who} opened all {tested} PM-published rule target(s) it could test but \
                 {mismatched} differed in size or in their first or last 4 KiB from the copy we \
                 serve"
            ),
            "those rules shadow a stock file, so the blocked reader is answered from the stock \
             file -- while the PackageManager parsed OUR copy and publishes its version and \
             signature for that path, a disagreement the app can measure",
        )
        .meaning(
            "A hidden app can open every file Android told it about, but for some of them it is \
             handed the ROM's original instead of your module's version -- while Android still \
             advertises your version's number and signature for that path. An app that checks \
             gets two different answers about one file.",
        )
        .owner("the kernel engine");
    }
    fail(
        NAME,
        format!(
            "{who} was answered ENOENT on {denied} of {tested} PM-published rule target(s)\
             {}",
            if mismatched > 0 { format!(", and {mismatched} more differed in size or content") } else { String::new() }
        ),
        "the PackageManager names those paths to the app while open() answers ENOENT -- \
         an inconsistency no stock device has, and one that crashes RASP code that walks \
         the package list",
    )
    .meaning(
        "A hidden app is being told those files do not exist, while Android tells it they do. \
         No ordinary device answers both ways about one file, and banking apps that walk the \
         package list crash on it. Stop hiding from that app, or drop the rules that publish \
         files to it. If your engine is too old to express the opt-out, the plan section says \
         so and names the version.",
    )
    .owner("the kernel engine")
}

fn check_no_rom_tmpfs() -> Check {
    let Ok(mi) = fs::read("/proc/self/mountinfo") else {
        return unmeasured(N_ROM_TMPFS, "cannot read /proc/self/mountinfo".into())
            .meaning("Could not read the mount table, so whether a module emptied a ROM folder this way is unknown.");
    };
    let mut hits: Vec<String> = Vec::new();
    for line in mi.split(|b| *b == b'\n').filter_map(|l| std::str::from_utf8(l).ok()) {
        let Some((pre, post)) = line.split_once(" - ") else { continue };
        if post.split_whitespace().next() != Some("tmpfs") {
            continue;
        }
        let Some(target) = pre.split_whitespace().nth(4) else { continue };
        if crate::absorb::on_rom_path_seen(target) {
            hits.push(target.to_string());
        }
    }
    let kept = crate::absorb::Kept::read(&[], &Default::default());
    if !hits.is_empty() && hits.iter().all(|t| kept.covers(Path::new("/"), Path::new(t))) {
        return chk(
            N_ROM_TMPFS,
            Verdict::Note,
            format!("{} ROM path(s) emptied by a tmpfs, left alone by your choice: {}", hits.len(), hits.join(", ")),
        )
        .oracle("any app can read it from its own mountinfo")
        .meaning("A module emptied these ROM folders with a mount, and your settings leave it in place. Any app can see it.")
        .owner("another module's installer");
    }
    if hits.is_empty() {
        pass(N_ROM_TMPFS, "no tmpfs mounted inside a ROM partition".into())
            .meaning("No ROM folder has been emptied by mounting scratch space over it.")
    } else {
        fail(
            N_ROM_TMPFS,
            format!("{} ROM path(s) emptied by a tmpfs: {}", hits.len(), hits.join(", ")),
            "stock never mounts tmpfs inside /system, /product or /vendor - any app can read it from its own mountinfo",
        )
        .meaning(format!(
            "{} ROM folder(s) were emptied by mounting scratch space over them. No stock device \
             does that, and any app can see it in its own mount table.",
            hits.len()
        ))
        .owner("another module's installer")
    }
}

fn check_no_foreign_rom_mount() -> Check {
    let Ok(mi) = fs::read("/proc/self/mountinfo") else {
        return unmeasured(N_FOREIGN_MOUNT, "cannot read /proc/self/mountinfo".into())
            .meaning("Could not read the mount table, so whether anything foreign is mounted over the ROM is unknown.");
    };
    foreign_mount_row(&crate::absorb::parse_mountinfo_bytes(&mi))
}

fn foreign_mount_row(rows: &[crate::absorb::MountRow]) -> Check {
    let hits = crate::absorb::foreign_rom_mounts(rows);
    let stock: Vec<String> = rows
        .iter()
        .filter(|r| crate::absorb::rom_over_rom(r, rows))
        .map(|r| format!("{} (root={}, dev={})", r.target.display(), r.root, r.dev))
        .collect();
    if hits.is_empty() && !stock.is_empty() {
        chk(
            N_FOREIGN_MOUNT,
            Verdict::Note,
            format!("{} ROM file(s) mounted over other ROM files: {}", stock.len(), stock.join(", ")),
        )
        .meaning(
            "Some phones do this themselves at boot, to pick the files for a region. NoMount did \
             not make these mounts and they carry no module's files.",
        )
    } else if hits.is_empty() {
        pass(N_FOREIGN_MOUNT, "no non-/data/adb bind or image mounted over a ROM partition".into())
            .meaning("Nothing outside the module system is mounted over a read-only ROM partition.")
    } else {
        fail(
            N_FOREIGN_MOUNT,
            format!("{} foreign mount(s) over the ROM: {}", hits.len(), hits.join(", ")),
            "a bind from /data/local/tmp or /cache, or an image over the ROM, is visible in any app's mountinfo just like a module mount",
        )
        .meaning(format!(
            "{} mount(s) over the ROM come from outside the module system - scratch space, cache, \
             or a disk image. Any app can read them in its own mount table.",
            hits.len()
        ))
        .owner("a mount made outside /data/adb")
    }
}

/// The engine row, then the build row when the engine answered.
fn check_engine() -> Vec<Check> {
    let version = Nm::new().version_full();
    let module = crate::mount::engine_module_loaded();
    let build_row = version.as_ref().ok().and_then(|(_, build)| {
        engine_build_row(
            module,
            build.as_deref(),
            crate::mount::suite_engine_build().as_deref(),
            crate::mount::module_loaded_for().as_deref(),
        )
    });
    let mut rows = vec![check_engine_live(version, module)];
    rows.extend(build_row);
    rows
}

/// Below this build the Suite leaves mounts over an app's own file alone: deleting a served one
/// can damage /data. An engine that sends no build is older.
fn app_files_stay(build: Option<&str>) -> bool {
    build.is_none_or(|b| build_older(b, "1.36.18") != Some(false))
}

pub(crate) fn app_files_stay_mounted() -> bool {
    app_files_stay(Nm::new().version_full().ok().and_then(|(_, b)| b).as_deref())
}

/// `a` older than `b`, both dotted numbers. `None` when either is not one.
fn build_older(a: &str, b: &str) -> Option<bool> {
    let parts = |s: &str| s.split('.').map(|p| p.parse::<u32>().ok()).collect::<Option<Vec<_>>>();
    let (mut a, mut b) = (parts(a)?, parts(b)?);
    let n = a.len().max(b.len());
    a.resize(n, 0);
    b.resize(n, 0);
    Some(a < b)
}

/// A boot loads this Suite's module unless none fits the kernel or the user placed their own,
/// so an older one is a finding as much as an older kernel engine. `None` when the builds cannot be compared, which is not a finding.
///
/// `loaded_for` is the engine build of the Suite that loaded the module this boot.
fn engine_build_row(
    module: bool,
    build: Option<&str>,
    want: Option<&str>,
    loaded_for: Option<&str>,
) -> Option<Check> {
    const NAME: &str = N_ENGINE_BUILD;
    let want = want?;
    // An engine that sends no build predates the build number.
    let older = match build {
        Some(b) => build_older(b, want)?,
        None => true,
    };
    let have = build.unwrap_or("unnumbered");
    let evidence = format!(
        "engine build {have}, {}; this Suite was released with {want}",
        crate::mount::engine_source_word(module)
    );
    if !older {
        return Some(pass(NAME, evidence));
    }
    if module && loaded_for != Some(want) {
        return Some(
            chk(NAME, Verdict::Warn, evidence)
                .meaning(format!(
                    "The engine module running now (build {have}) was loaded before the Suite was \
                     updated, and a soft reboot keeps it. Do a full reboot to load build {want}."
                ))
                .owner("the engine module"),
        );
    }
    if module {
        return Some(
            chk(NAME, Verdict::Warn, evidence)
                .meaning(format!(
                    "The engine module running now (build {have}) is older than this Suite (build \
                     {want}): none of the Suite's own modules loaded on this kernel, or a \
                     nomount.ko you placed was used first. Hiding still works, but the newer \
                     engine fixes are not running. /data/adb/nomount/boot.log says which one loaded."
                ))
                .owner("the engine module"),
        );
    }
    Some(
        chk(NAME, Verdict::Warn, evidence)
            .meaning(format!(
                "The NoMount engine built into this kernel (build {have}) is older than this Suite \
                 (build {want}). Hiding still works, but the newer engine fixes are not running, \
                 and the Suite cannot replace an engine that is part of the kernel. Flash a kernel \
                 built with engine {want} or newer."
            ))
            .owner("the kernel"),
    )
}

fn check_engine_live(version: Result<(u32, Option<String>)>, module: bool) -> Check {
    const NAME: &str = N_ENGINE_LIVE;
    let source = crate::mount::engine_source_word(module);
    match version {
        // v{v} is the wire protocol and only moves when the protocol does, so it cannot
        // tell two engine builds apart. The build string can, when the kernel sends one.
        Ok((v, build)) => pass(
            NAME,
            match &build {
                Some(b) => format!("Prism engine v{v} (build {b}, {source}) answered over netlink"),
                None => format!("Prism engine v{v} ({source}) answered over netlink"),
            },
        )
        .meaning(format!(
            "The kernel engine is running (v{v}). This is what serves your modules with no \
             mounts.{}",
            if !module && crate::mount::lkm_zip() {
                " It is built into this kernel, so the engine modules in the Suite stay unused. \
                 There is no need to reinstall the Suite for this kernel."
            } else {
                ""
            }
        )),
        Err(e) => fail(
            NAME,
            format!("nm could not get a version from the engine: {e:#}"),
            "not an oracle - nothing detects you by this. It means your modules are not being \
             served, so every other check below is describing a device that is not hiding anything",
        )
        .meaning(
            "The engine is not answering, so nothing is being injected. Everything below is \
             measuring a device with no hiding on it - not a clean bill of health.",
        )
        .owner("the kernel, or a module/kernel version mismatch"),
    }
}

const RULE_DEPENDENT: [&str; 8] = [
    N_DINO_STAT,
    N_DIR_INO_COLLIDE,
    N_INODE_BAND,
    N_SYNTH_DIR_INO,
    N_EROFS_SHAPE,
    N_MAPS_DELETED,
    N_PM_OPEN,
    N_XATTR_HIDDEN,
];

fn check_xattr_agrees_when_hidden(
    targets: &[PathBuf],
    public: &std::collections::HashSet<PathBuf>,
) -> Check {
    const NAME: &str = N_XATTR_HIDDEN;
    if targets.is_empty() {
        return na(NAME, "no live rules".into())
            .meaning("Nothing is being injected yet, so there is nothing to compare.");
    }
    let Ok(blocked) = Nm::new().uid_list_live() else {
        return unmeasured(NAME, "the engine would not list the per-UID hide set".into())
            .meaning("Not tested - the hide list could not be read.");
    };
    let blocked: Vec<u32> = blocked
        .into_iter()
        .filter(|u| crate::blocklist::appid(*u) >= crate::blocklist::FIRST_APP_APPID)
        .collect();
    let Some(&appid) = blocked.first() else {
        return na(NAME, "no app is hidden".into()).meaning(no_hidden_app());
    };
    // Root's view of each target: an app that reads the same bytes on a non-public rule is
    // being served the module's file, so hiding is not reaching it.
    let files: Vec<_> = targets
        .iter()
        .filter_map(|t| fs::File::open(t).ok().map(|f| (t, fingerprint(f))))
        .collect();
    if files.is_empty() {
        return unmeasured(NAME, "no rule target opens as root".into())
            .meaning("None of the injected files could be opened even as root, so the question this check asks could not be put.");
    }

    let stock = replaced_files();
    use std::os::unix::fs::PermissionsExt;
    let no_app_may = |p: &Path| p.metadata().is_ok_and(|m| m.permissions().mode() & 0o004 == 0);
    let counts = probe_as_uid(appid, || {
        let (mut leaked, mut inverse, mut denied) = (0u32, 0u32, 0u32);
        let (mut other, mut served_ours, mut twin, mut stock_view) = (0u32, 0u32, 0u32, 0u32);
        let mut same = [0u32; 3];
        for (i, (p, root_view)) in files.iter().enumerate() {
            let Ok(c) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) else {
                continue;
            };
            let (open_err, theirs) = match fs::File::open(p.as_path()) {
                Ok(f) => (None, fingerprint(f)),
                Err(e) => (Some(e.raw_os_error().unwrap_or(0)), None),
            };
            let opened = open_err.is_none();
            let lx = unsafe { libc::listxattr(c.as_ptr(), std::ptr::null_mut(), 0) };
            let name = c"security.selinux";
            let gx = unsafe {
                libc::getxattr(c.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0)
            };
            let xattr_answered = lx >= 0 || gx >= 0;
            if !opened {
                let hidden = open_err == Some(libc::ENOENT);
                if hidden {
                    denied += 1;
                    if xattr_answered {
                        leaked += 1;
                    }
                } else if !no_app_may(p) {
                    other += 1;
                }
            } else if !xattr_answered {
                inverse += 1;
            } else if theirs.is_none() {
                other += 1;
            } else if public.contains(*p) {
                // Meant to be seen.
            } else if theirs != *root_view {
                stock_view += 1;
            } else if stock.as_ref().and_then(|m| m.get(*p)) == Some(&true) {
                twin += 1;
            } else {
                if let Some(slot) = same.get_mut(served_ours as usize) {
                    *slot = i as u32 + 1;
                }
                served_ours += 1;
            }
        }
        [leaked, inverse, denied, other, served_ours, twin, stock_view, same[0], same[1], same[2]]
    });
    let [leaked, inverse, denied, other, served_ours, twin, stock_view, s0, s1, s2] = match counts {
        Ok(c) => c,
        Err(e) => return e.into_check(NAME),
    };
    let same: Vec<String> = [s0, s1, s2]
        .iter()
        .filter_map(|i| i.checked_sub(1).and_then(|i| files.get(i as usize)))
        .map(|(p, _)| p.display().to_string())
        .collect();
    let who = hidden_uid_label(appid, crate::blocklist::redact_hide_list());
    let replaced = stock.map(|_| [twin, stock_view]);
    xattr_verdict(&who, files.len(), [leaked, inverse, denied, other, served_ours], replaced, &same)
}

/// Which live rules replace a ROM file. None when the engine cannot say.
fn replaced_files() -> Option<std::collections::HashMap<PathBuf, bool>> {
    // The oldest engine known to send the flag. Without it every rule would read as an added file.
    const STOCK_FLAG_WIRE: u32 = 26;
    let nm = Nm::new();
    nm.version().is_ok_and(|v| v >= STOCK_FLAG_WIRE).then(|| nm.stock_rules()).flatten()
}

/// `n` = [leaked, inverse, denied, other, served_ours]: hidden files that answered xattr,
/// opened files that refused it, files hidden (ENOENT), files that failed some other way,
/// and files that opened with root's bytes on a non-public rule.
///
/// `replaced` = [same bytes as root, other bytes], for files that replace a ROM file. The first
/// are then not in served_ours. None: the engine did not say which files those are.
fn xattr_verdict(
    who: &str,
    files: usize,
    n: [u32; 5],
    replaced: Option<[u32; 2]>,
    same: &[String],
) -> Check {
    let [leaked, inverse, denied, other, served_ours] = n;
    let [twin, stock_view] = replaced.unwrap_or_default();
    const NAME: &str = N_XATTR_HIDDEN;
    if leaked > 0 {
        return fail(
            NAME,
            format!(
                "{who} was denied open() on {leaked} of {files} injected file(s) but still got \
                 an xattr answer for them"
            ),
            "the xattr surface is not applying the per-UID decision that open() is. \
             nm_listxattr() and nm_xattr_get() must both return -ENOENT to a caller \
             nm_hidden_from_caller() is true for",
        )
        .meaning(
            "An app you hid cannot open these files, but the kernel still answers questions \
             about them - so the app learns the file is there and that something is keeping it \
             away, which is louder than the file simply not existing.",
        )
        .owner("the kernel engine");
    }
    if inverse > 0 {
        return soft(
            NAME,
            format!(
                "{who}: {inverse} of {files} injected file(s) opened for the app but refused \
                 to answer xattr"
            ),
            "open() and the xattr surface disagree about the same file, so an app can tell an \
             injected file from a stock one by asking twice",
        )
        .meaning(
            "Nothing was leaked in the direction that matters most - no app you hid learned \
             about a file it could not open. But these files answered open() and then refused \
             xattr, which is the same disagreement with the signs swapped, and a stock file \
             never behaves that way. The two surfaces have to agree in both directions.",
        )
        .owner("the kernel engine")
        .kind("xattr-refused");
    }
    // The engine decides by app and rule, never by file: one file it kept from this app shows
    // that a replaced file reading the same as root's is the ROM's own content.
    let reached = denied > 0 || (replaced.is_some() && stock_view > 0);
    let unchanged = match twin {
        0 => String::new(),
        n => format!("; {n} are the same as the ROM's own"),
    };
    if denied == 0 && other == 0 && served_ours == 0 && (twin == 0 || reached) {
        return na(
            NAME,
            format!(
                "{who}: all {files} injected file(s) opened for the app as the stock file, or \
                 are public - nothing is hidden from it to compare{unchanged}"
            ),
        )
        .meaning(
            "Your modules only replace stock files, and the app you hid is served the stock \
             copy, so no file is kept from it and the disagreement this looks for has nowhere \
             to appear. Not a gap.",
        );
    }
    let more = served_ours as usize - same.len().min(served_ours as usize);
    let named = if same.is_empty() {
        String::new()
    } else if more > 0 {
        format!(" ({} and {more} more)", same.join(", "))
    } else {
        format!(" ({})", same.join(", "))
    };
    if !reached && other == 0 && served_ours == 0 && twin == 1 {
        return chk(
            NAME,
            Verdict::Note,
            format!(
                "{who}: 1 of {files} injected file(s) could be compared, and it is the same as \
                 the ROM's own"
            ),
        )
        .meaning(
            "A module replaces one ROM file with an identical copy, for example a hosts file \
             without entries yet. The app you hid reads the same content either way, so this \
             check cannot tell more. Nothing to fix.",
        );
    }
    // One such file can be an unedited hosts file; more than one is worth a look.
    let too_few = if replaced.is_some() { served_ours == 0 && twin < 2 } else { served_ours < 2 };
    if !reached && too_few {
        return unmeasured(
            NAME,
            format!(
                "{who}: no injected file was hidden from this app across {files} sampled; \
                 {other} failed to open for a reason other than ENOENT, {served_ours} opened \
                 with the bytes root sees on a non-public rule{named}"
            ),
        )
        .meaning(
            "Nothing was hidden from the app you hid, but not because every file is stock to \
             it: some could not be tested, or it read what root reads. That is harmless when \
             the module's copy is identical to stock. Not tested.",
        );
    }
    let kind = if served_ours > 0 { "added-file" } else { "same-content" };
    let served_ours = if reached { served_ours } else { served_ours + twin };
    if served_ours > 0 {
        return soft(
            NAME,
            format!(
                "{who}: {denied} of {files} injected file(s) were hidden, but {served_ours} \
                 opened with the bytes root sees on a non-public rule{named}"
            ),
            "either the module ships these files byte for byte as stock has them, or the \
             per-UID decision is not reaching them and the app you hid reads the module's copy",
        )
        .meaning(
            "The app you hid read exactly what root reads for these files. That is harmless \
             when the module's copy is identical to stock (a hosts file not yet edited, a \
             folder copied whole). If the module changed them, hiding is not applying to them.",
        )
        .owner("the module, or the kernel engine")
        .kind(kind);
    }
    pass(
        NAME,
        format!(
            "{who}: {denied} of {files} injected file(s) were hidden, and none of them answered xattr either{unchanged}"
        ),
    )
    .meaning("Every file hidden from an app you hid stayed hidden on the xattr surface too.")
}

pub fn device_checks() -> (Vec<Check>, Option<usize>, Option<usize>) {
    let Some(LiveRules {
        targets,
        engine_dirs,
        all_inject_targets,
        inject_sources,
        public,
        unread: unread_rules,
    }) = live_rules()
    else {
        let mut checks = check_engine();
        let answered = checks[0].verdict != Verdict::Fail;
        if answered {
            checks.push(
                fail(
                    N_RULE_DUMP,
                    "the engine answered its version but refused to list its rules".into(),
                    "not an oracle -- this is the audit failing to read the device, not the \
                     device leaking",
                )
                .meaning(
                    "The checks below that need the rule list could not run, and neither could \
                     the plan section's cross-checks against the live rules. Nothing in this \
                     report is a clean result. This row is the whole of the problem - the other \
                     'did not run' rows are its consequences, not separate faults.",
                ),
            );
        }
        checks.extend([
            check_zero_mount(),
            check_surfaces(),
            check_no_rom_tmpfs(),
            check_no_foreign_rom_mount(),
        ]);
        for name in RULE_DEPENDENT {
            checks.push(
                unmeasured(name, "the engine would not list its rules".into())
                    .meaning("Not tested - the rule list this needs could not be read."),
            );
        }
        return (checks, None, None);
    };
    let parents = parents_of(&targets);
    let mut checks = check_engine();
    checks.extend([
        check_zero_mount(),
        check_surfaces(),
        check_dino_matches_stat(&targets),
        check_inode_band(&targets, &engine_dirs),
        check_synth_dir_ino(&targets, &engine_dirs),
        check_dir_ino_collision(&targets, &engine_dirs),
        check_erofs_dir_shape(&targets),
        check_maps_not_deleted(&all_inject_targets, &targets),
        check_pm_apks_open_when_hidden(&targets, &inject_sources),
        check_xattr_agrees_when_hidden(&targets, &public),
        check_no_rom_tmpfs(),
        check_no_foreign_rom_mount(),
    ]);
    if unread_rules > 0 {
        // The checks above ran, but over a rule set we know is short, so a PASS from any of
        // them covers only what parsed. This row is what stops the whole report settling on
        // "clean": one Unmeasured makes Tally::complete() false, and the headline becomes
        // "not fully measured" instead.
        checks.push(
            unmeasured(
                N_RULE_DUMP,
                format!(
                    "{unread_rules} line(s) of the engine's rule list could not be read, so \
                     the {} check(s) that read live rules saw an incomplete set",
                    RULE_DEPENDENT.len()
                ),
            )
            .meaning(
                "The engine listed its rules and some lines were in a shape this build does \
                 not know -- usually an engine newer than the Suite. Rules missing from the \
                 list look exactly like rules that went away, so nothing below that counts \
                 rules is a clean result. Update the Suite to match the engine.",
            ),
        );
    }
    (checks, Some(targets.len()), Some(parents.len()))
}

/// Rows the owner of this device has accepted, one id or name per line, `#` comments.
pub(crate) const ACCEPTED_PATH: &str = "/data/adb/nomount/accepted.list";

/// Parse that file. `None` (unreadable, or absent) accepts nothing.
///
/// Silence has to be ASKED for. A read that failed must never produce it, which is the same
/// rule the fail-open reads in ghost.rs and blocklist.rs follow: not being able to tell is
/// not permission.
pub(crate) fn accepted_rows(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or_default()
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default().trim())
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect()
}

/// Downgrade a named Warn to a Note, and say so in its own evidence.
///
/// The ladder rule on `soft()` is untouched and must stay that way: a tell the audit
/// MEASURED reads as attention by default, because grading a live oracle as info is what
/// let a report name one and still say `verdict: clean`. This changes nothing about what is
/// measured, what evidence is printed, or what oracle is quoted -- the row still says a
/// detector can see it. It only lets the owner mark a row as a trade they have chosen, so
/// it stops competing for attention with the ones they have not seen yet.
///
/// Deliberately only Warn. An Unmeasured row cannot be accepted away, because "I know" is
/// not something you can say about a thing that was never measured, and Fail/Reboot are
/// about the Suite being broken rather than visible.
///
/// Returns the rows taken out. `all_ran`: every row was looked for, so a line that names none
/// of them can be reported.
pub(crate) fn apply_accepted(
    checks: &mut Vec<Check>,
    accepted: &[String],
    all_ran: bool,
) -> Vec<Check> {
    let names = |c: &Check, a: &String| *a == c.id || *a == c.name;
    let (rows, kept): (Vec<Check>, Vec<Check>) = std::mem::take(checks)
        .into_iter()
        .partition(|c| c.verdict == Verdict::Warn && accepted.iter().any(|a| names(c, a)));
    *checks = kept;
    let unused: Vec<&str> = accepted
        .iter()
        .filter(|a| !rows.iter().any(|c| names(c, a)))
        .map(String::as_str)
        .collect();
    if all_ran && !unused.is_empty() {
        checks.push(
            chk(
                "accepted line without a warning",
                Verdict::Note,
                format!("{} line(s) in {ACCEPTED_PATH}: {}", unused.len(), unused.join(", ")),
            )
            .meaning(
                "These lines match no warning now. Either the problem is gone, or the line is \
                 misspelled. Only warnings can be accepted.",
            ),
        );
    }
    if rows.is_empty() {
        return rows;
    }
    let taken: Vec<String> = rows.iter().map(|c| format!("{} ({})", c.name, c.evidence)).collect();
    // One line, and it is not optional. Dropping a row the audit MEASURED without saying so
    // is the false-clean bug this whole ladder exists to prevent -- the report would name no
    // oracle and read clean while one was live. Accepting a trade is the owner's to make;
    // concealing that a trade was made is not.
    checks.push(
        chk(
            N_ACCEPTED,
            Verdict::Note,
            format!("{} row(s) accepted in {ACCEPTED_PATH}: {}", taken.len(), taken.join("; ")),
        )
        .meaning(
            "These were measured and are still true; you have marked them as trades you \
             have chosen, so they are kept out of the findings. `nomount accept --undo` with \
             the row's id brings one back.",
        ),
    );
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_probe_harness_brings_back_what_the_child_counted() {
        let me = unsafe { libc::getuid() };
        assert_eq!(probe_as_uid(me, || [7u32]), Ok([7]));
        assert_eq!(probe_as_uid(me, || [1u32, 2, 3]), Ok([1, 2, 3]));
        // u32::MAX used to be the in-band "could not drop" sentinel, so a probe
        // that legitimately answered it was reported as unmeasured.
        assert_eq!(probe_as_uid(me, || [u32::MAX]), Ok([u32::MAX]));
        assert_eq!(probe_as_uid(me, || [u32::MAX, 1]), Ok([u32::MAX, 1]));
    }

    #[test]
    fn a_synthesized_dir_inode_outside_the_stock_range_is_reported_either_side() {
        // The test this replaced was `ino > stock_max * 8`, one-sided and multiplicative.
        // Inside the range: nothing to say.
        assert_eq!(band_side(100, 900, 500), None);
        assert_eq!(band_side(100, 900, 100), None);
        assert_eq!(band_side(100, 900, 900), None);
        // Below it -- what the in-band placer produces when this parent's own stock
        // directories happen to sit high in the partition's band. The old test passed it.
        assert_eq!(band_side(100, 900, 99), Some(("below", 1)));
        assert_eq!(band_side(1_800_000, 2_000_000, 5_101), Some(("below", 1_794_899)));
        // Above whatever the FILESYSTEM has issued is the oracle, and the caller passes
        // that range in - a number above the direct siblings but inside the mount's own
        // span is the next one its counter would hand a real directory, not a tell.
        assert_eq!(band_side(100, 900, 901), Some(("above", 1)));
        // The live CPH2747 shape: priv-app's direct stock children are 2..74, but the same
        // overlay mount has already issued up to 200 further down, and two directories of
        // ours take 201 and 202 - so the caller's hi is 200 + 2 and both are in range.
        assert_eq!(band_side(2, 202, 201), None);
        assert_eq!(band_side(2, 202, 202), None);
        // Against the direct children alone they would have read as 127 and 128 above,
        // which is the comparison this replaced.
        assert_eq!(band_side(2, 74, 201), Some(("above", 127)));
        // The amax+1 fallback is still far outside anything the mount has issued.
        assert_eq!(band_side(2, 202, 89_750_659), Some(("above", 89_750_457)));
        // The amax+1 fallback the kernel comment calls a real tell: 9,000,001 against a
        // parent whose stock max is 2,000,000 is under 8x it, so the old test passed it.
        assert_eq!(
            band_side(1_800_000, 2_000_000, 9_000_001),
            Some(("above", 7_000_001))
        );
        // A range we could not establish is not an outlier, it is unranged.
        assert_eq!(band_side(0, 0, 12_345), None);
    }

    #[test]
    fn the_seccomp_field_is_read_and_not_confused_with_the_filter_count() {
        // Seccomp_filters sorts next to Seccomp and is a different number: reading the
        // wrong one would call an unfiltered process filtered, or the reverse.
        let st = "Name:\tnomount\nSeccomp:\t2\nSeccomp_filters:\t1\nSpeculation_Store_Bypass:\tthread vulnerable\n";
        assert_eq!(seccomp_mode_from_status(st), Some(2));
        assert_eq!(
            seccomp_mode_from_status("Seccomp_filters:\t1\nSeccomp:\t0\n"),
            Some(0)
        );
        // No field at all is "do not know", which must not read as "filtered".
        assert_eq!(seccomp_mode_from_status("Name:\tnomount\n"), None);
        assert_eq!(seccomp_mode_from_status("Seccomp:\t\n"), None);
    }

    #[test]
    fn a_filtered_run_says_why_it_measured_nothing_rather_than_going_silent() {
        // The WebUI execs us from an app-spawned root shell, which carries that app's
        // seccomp filter; the filter survives fork and exec and denies setgroups, so no
        // uid-dropping probe can run. Reported as "probe child said nothing", that cost
        // a long hunt - the text has to name the cause and the way round it.
        let c = ProbeFail::Filtered(2).into_check(N_PM_OPEN);
        assert_eq!(c.verdict, Verdict::Unmeasured);
        assert!(c.evidence.contains("seccomp mode 2"), "{}", c.evidence);
        assert!(!c.evidence.contains("said nothing"), "{}", c.evidence);
        assert!(c.meaning.contains("WebUI"), "{}", c.meaning);
        assert!(c.meaning.contains("from a terminal"), "{}", c.meaning);

        // And a child that was killed anyway names the signal rather than silence.
        let k = ProbeFail::Killed(libc::SIGSYS).into_check(N_PM_OPEN);
        assert_eq!(k.verdict, Verdict::Unmeasured);
        assert!(k.evidence.contains("SIGSYS"), "{}", k.evidence);
        let other = ProbeFail::Killed(libc::SIGKILL).into_check(N_PM_OPEN);
        assert!(other.evidence.contains("signal 9"), "{}", other.evidence);
        assert!(!other.evidence.contains("SIGSYS"), "{}", other.evidence);
    }

    #[test]
    fn redaction_covers_the_pm_open_probe() {
        assert_eq!(hidden_uid_label(10422, false), "uid 10422 (hidden)");
        assert_eq!(hidden_uid_label(10422, true), "a hidden app");
        for uid in [10000u32, 10384, 10422, 10471, 1_010_471, 99_999] {
            assert!(
                !hidden_uid_label(uid, true).contains(&uid.to_string()),
                "uid {uid} leaked through redaction"
            );
        }
    }

    #[test]
    fn a_synthesized_dir_is_not_stock_population() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("allours");
        std::fs::create_dir(&dir).unwrap();
        let mut targets = Vec::new();
        for n in ["a", "b", "c", "d"] {
            let f = dir.join(n);
            std::fs::write(&f, b"x").unwrap();
            targets.push(f);
        }
        let vdir = dir.join("nested");
        std::fs::create_dir(&vdir).unwrap();

        let judged = check_inode_band(&targets, &[]);
        let skipped = check_inode_band(&targets, std::slice::from_ref(&vdir));
        // check_inode_band has no fail() arm at all, so asserting "not Fail" asserted
        // nothing. What this test is for is that naming the synthesized directory
        // removes it from the stock population, so assert that the two calls actually
        // differ and that the excluded one has nothing left to compare.
        assert_eq!(
            skipped.verdict,
            Verdict::NotApplicable,
            "with the synthesized dir excluded there is no stock population to compare \
             against, so the check has nothing to judge - got {:?} ({})",
            skipped.verdict,
            skipped.evidence
        );
        assert_ne!(
            judged.verdict,
            Verdict::Fail,
            "a directory with no ROM content must never FAIL the band check"
        );
    }

    #[test]
    fn the_inode_band_note_counts_every_all_ours_bucket() {
        let d = "/product/overlay".to_string();
        let groups = vec![
            (d.clone(), 35, 80, 35),
            (d.clone(), 35, 81, 24),
            (d.clone(), 35, 82, 2),
            (d.clone(), 35, 83, 17),
            (d.clone(), 27, 83, 2),
        ];
        assert_eq!(
            band_evidence(&groups),
            "80 injected inode(s) in 5 all-ours bucket(s), no stock there - /product/overlay: \
             35 in dev 35 80M, 24 in dev 35 81M, 17 in dev 35 83M, 2 in dev 27 83M, \
             2 in dev 35 82M"
        );

        let mut many: Vec<(String, u64, u64, usize)> =
            (0..12).map(|b| ("/product/app".to_string(), 7, b, 1)).collect();
        many.push(("/system/app".to_string(), 9, 3, 5));
        let got = band_evidence(&many);
        assert!(got.starts_with("17 injected inode(s) in 13 all-ours bucket(s)"), "{got}");
        assert!(got.contains("/system/app: 5 in dev 9 3M; /product/app: 1 in dev 7 0M"), "{got}");
        assert!(got.ends_with("; +3 more bucket(s)"), "{got}");
    }

    #[test]
    fn an_image_mounted_over_the_rom_is_reported() {
        let mi = "\
205 1 254:78 / /data rw,nosuid,nodev,noatime shared:2 - f2fs /dev/block/dm-78 rw
35 1 254:25 / /product ro,noatime - erofs /dev/block/dm-25 ro
41 35 179:12 / /product/etc/firmware ro,noatime - vfat /dev/block/sde12 ro
42 35 0:41 / /product/overlay ro,relatime - overlay overlay ro
44 205 254:78 /adb/modules/foo/my_product/x /my_product/x rw,noatime - f2fs /dev/block/dm-78 rw
88 35 7:12 / /product/app/Foo ro,relatime - ext4 /dev/block/loop12 ro";
        let hits = crate::absorb::foreign_rom_mounts(&crate::absorb::parse_mountinfo(mi));
        assert_eq!(hits.len(), 1, "expected only the image, got {hits:?}");
        assert!(hits[0].starts_with("/product/app/Foo "), "got {}", hits[0]);
        use crate::absorb::is_loop_dev;
        assert!(is_loop_dev("7:12") && !is_loop_dev("254:78") && !is_loop_dev("179:12"));
        let imaged = crate::absorb::rom_image_mounts(&crate::absorb::parse_mountinfo(mi));
        assert_eq!(imaged.len(), 1, "the image is what absorb must still name");
    }

    #[test]
    fn a_maps_pathname_survives_a_space_in_it() {
        let plain = "7f8a00000-7f8a01000 r--p 00000000 fe:29 1234    /product/app/Foo/Foo.apk";
        assert_eq!(maps_pathname(plain), Some("/product/app/Foo/Foo.apk"));

        let spaced = "7f8a00000-7f8a01000 r--p 00000000 fe:29 1234    /product/app/My App/My App.apk";
        assert_eq!(maps_pathname(spaced), Some("/product/app/My App/My App.apk"));

        assert_eq!(maps_pathname("7f8a00000-7f8a01000 rw-p 00000000 00:00 0 "), None);
        assert_eq!(maps_pathname("short line"), None);
    }

    #[test]
    fn the_maps_inode_is_read_from_the_column_pathname_skips() {
        let plain = "7f8a00000-7f8a01000 r--p 00000000 fe:29 1234    /product/app/Foo/Foo.apk";
        assert_eq!(maps_dev_ino(plain).map(|x| x.1), Some(1234));

        // a space in the pathname must not shift the inode column
        let spaced = "7f8a00000-7f8a01000 r--p 00000000 fe:29 99  /product/app/My App/My App.apk";
        assert_eq!(maps_dev_ino(spaced).map(|x| x.1), Some(99));
        assert_eq!(maps_pathname(spaced), Some("/product/app/My App/My App.apk"));

        // an anonymous mapping reports inode 0, which the check must not compare
        assert_eq!(maps_dev_ino("7f8a00000-7f8a01000 rw-p 00000000 00:00 0 "), Some(("00:00", 0)));
        assert_eq!(maps_dev_ino("short line"), None);
    }

    #[test]
    fn an_unreadable_parent_is_unmeasured_not_not_applicable() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("locked");
        std::fs::create_dir(&dir).unwrap();
        let f = dir.join("x");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();

        // Running as root, CAP_DAC_OVERRIDE defeats chmod 000 and `blocked` is false,
        // so the whole body was skipped and this test asserted nothing while passing.
        // Say so instead of reporting a green it did not earn.
        let blocked = getdents(&dir).is_none();
        if !blocked {
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            eprintln!(
                "SKIPPED an_unreadable_parent_is_unmeasured_not_not_applicable: this process                  can still read a 0o000 directory (running as root?), so the case under test                  cannot be produced here"
            );
            return;
        }
        {
            let c = check_dino_matches_stat(std::slice::from_ref(&f));
            assert_eq!(
                c.verdict.tag(),
                "UNMEASURED",
                "an unreadable directory must not read as \"nothing to compare\""
            );
            let b = check_inode_band(std::slice::from_ref(&f), &[]);
            assert_eq!(b.verdict.tag(), "UNMEASURED");
        }
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }

    #[test]
    fn every_shipped_check_name_has_its_own_id() {
        let names = ALL_CHECK_NAMES;
        let mut ids: Vec<String> = names.iter().map(|n| slug(n)).collect();
        assert!(ids.iter().all(|i| i != "unnamed-check"), "a check name lost its id: {ids:?}");
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), n, "two checks share an id");
        assert_eq!(slug(N_ENGINE_LIVE), "engine-responding");
    }

    #[test]
    fn a_mapping_shows_the_device_maps_prints() {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(dev_text(libc::makedev(7, 1)), "07:01");
        assert_eq!(dev_text(libc::makedev(0, 16)), "00:10");
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        std::fs::write(&a, "x").unwrap();
        std::fs::write(&b, "x").unwrap();
        let st = std::fs::metadata(&a).unwrap().dev();
        assert!(mapped_dev(&a).is_some());
        let ours: HashSet<&Path> = [a.as_path()].into();
        assert_eq!(stock_sibling_maps_elsewhere(&a, &ours), mapped_dev(&b).unwrap() != dev_text(st));
        let both: HashSet<&Path> = [a.as_path(), b.as_path()].into();
        assert!(!stock_sibling_maps_elsewhere(&a, &both), "no stock file to compare with");
    }

    #[test]
    fn a_built_in_engine_older_than_the_suite_is_named() {
        let row = |module, build, want| engine_build_row(module, build, want, want);
        let old = row(false, Some("1.36.14"), Some("1.36.15")).unwrap();
        assert_eq!(old.verdict, Verdict::Warn);
        assert!(old.oracle.is_none(), "no app can see this");
        assert!(old.meaning.contains("1.36.14") && old.meaning.contains("1.36.15"));
        assert_eq!(row(false, None, Some("1.36.15")).unwrap().verdict, Verdict::Warn);
        let kept = row(true, Some("1.36.14"), Some("1.36.15")).unwrap();
        assert_eq!(kept.verdict, Verdict::Warn, "a module kept from before the update");
        assert!(!kept.meaning.contains("Flash a kernel"), "another kernel is not the fix");
        for loaded_for in [None, Some("1.36.14")] {
            let soft = engine_build_row(true, Some("1.36.14"), Some("1.36.15"), loaded_for).unwrap();
            assert!(soft.meaning.contains("full reboot"), "{}", soft.meaning);
        }
        for (module, build) in [(false, "1.36.15"), (false, "1.37"), (true, "1.36.15")] {
            assert_eq!(row(module, Some(build), Some("1.36.15")).unwrap().verdict, Verdict::Pass);
        }
        assert!(row(false, Some("1.36.14"), None).is_none(), "no stamp, nothing to compare");
        assert!(row(false, Some("dev"), Some("1.36.15")).is_none());
        assert_eq!(build_older("1.36.9", "1.36.15"), Some(true), "numbers, not text");
        assert_eq!(build_older("1.36", "1.36.0"), Some(false));
    }

    /// ALL_CHECK_NAMES is hand-written, and the uniqueness/slug gate iterates it rather
    /// than the checks device_checks() builds - so a new check that someone forgets to
    /// add is invisible to that gate, slug collision and all. Scan the source instead.
    #[test]
    fn every_check_name_constant_is_listed_in_all_check_names() {
        const SRC: &str = include_str!("audit.rs");
        let declared: Vec<&str> = SRC
            .lines()
            .filter_map(|l| l.trim_start().strip_prefix("pub(crate) const N_"))
            .filter_map(|r| r.split(':').next())
            .collect();
        assert!(
            declared.len() >= 14,
            "the source scan found only {} check-name constants, so it is not matching \
             the declarations any more",
            declared.len()
        );
        let list = SRC
            .split("ALL_CHECK_NAMES: [&str; ")
            .nth(1)
            .and_then(|t| t.split("];").next())
            .expect("the ALL_CHECK_NAMES literal must be findable");
        for name in &declared {
            assert!(
                list.contains(&format!("N_{name}")),
                "N_{name} is a check-name constant that ALL_CHECK_NAMES does not list, so \
                 the id-uniqueness gate never sees it"
            );
        }
        assert_eq!(
            declared.len(),
            ALL_CHECK_NAMES.len(),
            "{} check-name constants are declared but ALL_CHECK_NAMES holds {}",
            declared.len(),
            ALL_CHECK_NAMES.len()
        );
    }

    #[test]
    fn a_bind_from_outside_modules_is_still_a_module_mount() {
        let mi = "\
25 2 254:81 / /data rw,nosuid,nodev,noatime - f2fs /dev/block/dm-81 rw
30311 2105 254:81 /adb/rvhc/youtube-morphe-jhc-arm64.apk /data/app/~~j9==/com.google.android.youtube-Zv==/base.apk rw,nosuid,nodev,noatime - f2fs /dev/block/dm-81 rw
";
        let rows = crate::absorb::parse_mountinfo(mi);
        let roots = crate::absorb::fs_roots(&rows);
        let srcs: Vec<_> = rows
            .iter()
            .filter_map(|r| crate::absorb::source_of(r, &roots))
            .filter(|s| s.starts_with("/data/adb"))
            .collect();
        assert_eq!(srcs.len(), 1, "the rvhc bind must resolve under /data/adb");
        assert_eq!(srcs[0], Path::new("/data/adb/rvhc/youtube-morphe-jhc-arm64.apk"));
        assert!(crate::absorb::module_dir_of(&srcs[0]).is_none());
    }

    #[test]
    fn a_rule_list_that_did_not_fully_parse_cannot_report_clean() {
        // The engine answers, so `nm list` succeeds and the "would not list its rules" arm
        // never fires -- but lines the parser cannot read are dropped, and a rule missing
        // from the list is indistinguishable from a rule that went away. Every
        // RULE_DEPENDENT check then took its vacuous branch and the report read `clean` on
        // a device serving hundreds of rules.
        let (rules, unread) = crate::nm::parse_list_counted(
            "/a -> /b\n!! not a rule line !!\n/c (virtual dir)\n\n",
        );
        assert_eq!(rules.len(), 2);
        assert_eq!(unread, 1, "a line the parser could not read must be counted, not dropped");

        // One Unmeasured row is the whole guardrail: it makes complete() false, so the
        // ladder in check.rs can never fall through to "clean".
        let row = unmeasured(N_RULE_DUMP, "1 line(s) ... could not be read".into());
        assert!(!crate::check::Tally::of(std::slice::from_ref(&row)).complete());
        let r = crate::check::Report {
            accepted: Vec::new(),
            cache_kept: None,
            ts: 0,
            started_ms: 0,
            sections: vec![crate::check::Section::Device],
            engine: Some(34),
            rules: Some(0),
            directories: Some(0),
            facts: Vec::new(),
            checks: vec![row, pass(N_SURFACES, "none".into())],
        };
        assert_ne!(r.verdict(), "clean", "a short rule list must never read as clean");
        assert!(r.verdict().contains("not fully measured"), "{}", r.verdict());

        // And pin the call itself: live_rules() going back to the uncounted parser is
        // exactly the regression, and it is invisible at runtime.
        let src = include_str!("audit.rs");
        let body = &src[src.find("fn live_rules(").expect("live_rules exists")..];
        let body = &body[..body.find("\n}\n").expect("live_rules has an end")];
        assert!(
            body.contains("parse_list_counted("),
            "live_rules must keep the dropped-line count"
        );
        assert!(
            !body.contains("crate::nm::parse_list("),
            "live_rules must not use the uncounted parser"
        );
    }

    #[test]
    fn a_measured_tell_is_a_warning_and_keeps_its_oracle() {
        // This pinned NOTE until 1.3.209. Every soft() site is a probe's else-branch and
        // passes measured evidence, so grading it "info" let a report that had just named
        // a live oracle still read `verdict: clean`.
        let s = soft(N_INODE_BAND, "evidence".into(), "the recipe");
        assert_eq!(s.verdict.tag(), "WARN", "a tell the audit measured must read as attention");
        assert_eq!(s.verdict.severity(), "attention");
        assert_eq!(s.oracle.as_deref(), Some("the recipe"));
        assert_ne!(s.verdict.tag(), Verdict::Note.tag());
        assert_eq!(
            crate::check::Tally::of(std::slice::from_ref(&s)).open_failures(),
            0,
            "a measured tell must not change the exit code"
        );
    }

    #[test]
    fn an_accepted_row_leaves_the_findings_but_never_leaves_silently() {
        let mk_warn = || soft(N_SYNTH_DIR_INO, "ino=89750657".into(), "a filtered find");
        let mk_unmeasured = || unmeasured(N_RULE_DUMP, "3 line(s) unread".into());

        // Unreadable or absent accepts NOTHING. Not being able to read the file is not
        // permission to go quiet -- that is the bug this audit opened with.
        assert!(accepted_rows(None).is_empty());
        let mut v = vec![mk_warn()];
        apply_accepted(&mut v, &accepted_rows(None), false);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].verdict.tag(), "WARN", "silence must be asked for");

        // Named, the row goes -- and a Note takes its place naming it and its evidence.
        let id = mk_warn().id;
        let acc = accepted_rows(Some(&format!("# mine\n{id}\n\n")));
        let mut v = vec![
            mk_warn(),
            mk_unmeasured(),
            pass(N_INODE_BAND, "every injected inode shares a bucket".into()),
        ];
        apply_accepted(&mut v, &acc, false);
        assert!(
            !v.iter().any(|c| c.id == id),
            "the accepted row must not stay in the findings"
        );
        let note = v.iter().find(|c| c.name == N_ACCEPTED).expect("the disclosure is not optional");
        assert_eq!(note.verdict.tag(), "NOTE");
        assert!(note.evidence.contains(N_SYNTH_DIR_INO), "{}", note.evidence);
        assert!(note.evidence.contains("ino=89750657"), "evidence survives: {}", note.evidence);

        // Nothing else moves. An Unmeasured row cannot be accepted away: "I know" is not
        // sayable about something that was never measured.
        assert!(v.iter().any(|c| c.verdict.tag() == "UNMEASURED"));
        assert!(v.iter().any(|c| c.verdict.tag() == "PASS"));
        let u_id = mk_unmeasured().id;
        let mut only_u = vec![mk_unmeasured()];
        apply_accepted(&mut only_u, &accepted_rows(Some(&format!("{u_id}\n"))), false);
        assert_eq!(only_u.len(), 1, "no disclosure row, because nothing was accepted");
        assert_eq!(only_u[0].verdict.tag(), "UNMEASURED");

        // By display name too; an unknown name is inert and adds no Note.
        let mut v = vec![mk_warn()];
        apply_accepted(&mut v, &accepted_rows(Some(&format!("{N_SYNTH_DIR_INO}\n"))), false);
        assert!(v.iter().any(|c| c.name == N_ACCEPTED));
        let mut v = vec![mk_warn()];
        apply_accepted(&mut v, &accepted_rows(Some("no-such-check\n")), false);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].verdict.tag(), "WARN");
    }

    #[test]
    fn a_by_design_bind_is_a_note_not_a_warning() {
        let src = include_str!("audit.rs");
        let mut sites = 0;
        for (at, _) in src.match_indices("N_ZERO_MOUNT,") {
            let after = &src[at..(at + 60).min(src.len())];
            if !after.contains("Verdict::") {
                continue;
            }
            assert!(
                after.contains("Verdict::Note"),
                "a by-design zero-mount arm was graded something other than Note; \
                 read the ladder rule on `soft()` before changing this: {after}"
            );
            sites += 1;
        }
        assert_eq!(sites, 3, "expected exactly the three by-design arms of check_zero_mount");

        let name = N_ZERO_MOUNT;
        let by_design = chk(name, Verdict::Note, "1 module mount(s) visible: /my_product/x".into())
            .oracle("any app can read /proc/self/mountinfo");
        assert_eq!(by_design.verdict.tag(), "NOTE");
        assert_eq!(by_design.verdict.severity(), "info");
        let r = crate::check::Report {
            accepted: Vec::new(),
            cache_kept: None,
            ts: 0,
            started_ms: 0,
            sections: vec![crate::check::Section::Device],
            engine: Some(31),
            rules: Some(257),
            directories: Some(40),
            facts: Vec::new(),
            checks: vec![by_design, pass(N_SURFACES, "none".into())],
        };
        assert_eq!(r.verdict(), "clean", "a by-design bind must not put a warning on the card");
        assert!(r.text().contains("[NOTE] zero-mount posture"), "{}", r.text());
        assert!(r.json().contains("\"verdict\":\"note\""), "{}", r.json());
    }

    #[test]
    fn a_my_partition_path_is_on_the_rom() {
        assert!(on_rom_partition(Path::new("/my_product/priv-app/Foo")));
        assert!(on_rom_partition(Path::new("/system/etc/nmt")));
        assert!(on_rom_partition(Path::new("/product/priv-app/Mms")));
        assert!(!on_rom_partition(Path::new("/data/app/~~a/com.x-b/base.apk")));
        assert!(!Path::new("/my_product/priv-app/Foo").starts_with("/my_"));
    }

    #[test]
    fn a_hardlinked_rom_file_is_not_a_subject_of_the_collision_check() {
        // check_dir_ino_collision itself is gated on on_rom_partition(), which no tempdir path
        // satisfies, so the predicate that keeps the ROM's own hardlinks out of the subject set
        // is pinned here directly. A file target reports the STOCK inode while its rule is live
        // but unserved, and a ROM that hardlinks that file has a second legitimate name for it -
        // which read as "the engine created two names for one inode".
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        std::fs::write(&a, b"x").unwrap();
        assert!(!hard_linked(&a), "a file with one name must stay a subject");

        let b = d.path().join("b");
        std::fs::hard_link(&a, &b).unwrap();
        assert!(hard_linked(&a), "a hardlinked ROM file must be excluded");
        assert!(hard_linked(&b));

        // Directories always have nlink >= 2, which is why the caller only applies this to files.
        assert!(hard_linked(d.path()), "the exclusion would swallow every synthesized directory");
    }

    #[test]
    fn the_collision_check_has_no_subject_without_a_synthesized_dir() {
        let c = check_dir_ino_collision(&[], &[]);
        assert_eq!(c.verdict.tag(), "N/A", "a vacuous walk must not read as a pass");
        assert_eq!(c.evidence, "the engine synthesized nothing");
    }

    #[test]
    fn the_xattr_check_is_quiet_when_there_are_no_rules() {
        let c = check_xattr_agrees_when_hidden(&[], &Default::default());
        assert_eq!(c.verdict.tag(), "N/A");
        assert_eq!(c.evidence, "no live rules");
        assert!(
            !c.meaning.contains("even as root"),
            "must not claim root could not open files that do not exist: {}",
            c.meaning
        );
    }

    #[test]
    fn a_synthesized_dir_with_no_stock_dir_on_its_device_is_not_a_pass() {
        let off = vec!["/product/overlay/Vdir dev 35".to_string()];
        let c = synth_dir_verdict(1, 0, &[], &off, &[]);
        assert_eq!(c.verdict.tag(), "UNMEASURED", "{}", c.evidence);
        assert!(c.evidence.contains("/product/overlay/Vdir dev 35"), "{}", c.evidence);

        let c = synth_dir_verdict(0, 0, &[], &off, &[]);
        assert_eq!(c.verdict.tag(), "UNMEASURED", "compared nothing, but there was a subject");

        assert_eq!(synth_dir_verdict(1, 0, &[], &[], &[]).verdict.tag(), "PASS");
        assert_eq!(synth_dir_verdict(0, 0, &[], &[], &[]).verdict.tag(), "N/A");
        let hit = vec!["/product/overlay/V ino=83232001 (stock max here 26)".to_string()];
        assert_eq!(synth_dir_verdict(1, 0, &hit, &off, &[]).verdict.tag(), "WARN");
        assert_eq!(
            synth_dir_verdict(2, 1, &[], &[], &[]).evidence,
            "2 parent(s) clean, but 1 could not be read and were not checked"
        );

        let many: Vec<String> = (0..7).map(|i| format!("/product/overlay/V{i} dev 35")).collect();
        let c = synth_dir_verdict(0, 0, &[], &many, &[]);
        assert!(c.evidence.ends_with("/product/overlay/V4 dev 35, +2 more"), "{}", c.evidence);
    }

    #[test]
    fn a_synthesized_dir_with_no_stock_sibling_is_ranged_from_an_ancestor() {
        use std::os::unix::fs::MetadataExt;
        // The CPH2449 shape: Mms is stock, the engine's lib/ and lib/arm64 are the only
        // directories under it, and the stock range lives one level further up.
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let stock = ["BlackListApp", "Contacts", "Mms"];
        for s in stock {
            fs::create_dir(root.join(s)).unwrap();
        }
        let mms = root.join("Mms");
        let lib = mms.join("lib");
        let arm64 = lib.join("arm64");
        fs::create_dir_all(&arm64).unwrap();
        let ours = vec![lib.clone(), arm64.clone()];
        let dev = fs::metadata(root).unwrap().dev();
        let inos: Vec<u64> =
            stock.iter().map(|s| fs::metadata(root.join(s)).unwrap().ino()).collect();
        let want = (*inos.iter().min().unwrap(), *inos.iter().max().unwrap());

        assert_eq!(
            stock_range_on_dev(&mms, dev, &ours, STOCK_SCAN_CAP),
            (None, true),
            "only ours under Mms"
        );
        // Both of ours took a number from the counter behind that range, so both parents
        // judge against it with an allowance of two, not one each.
        let at_root = AncestorRange { lo: want.0, hi: want.1, complete: true, ours: 2 };
        let mut cache = HashMap::new();
        // arm64's parent is lib: Mms has nothing stock, the level above does.
        assert_eq!(
            ancestor_stock_range(&lib, dev, &ours, &mut cache),
            Some((root.to_path_buf(), at_root))
        );
        // lib's parent is Mms: the first ancestor tried already has the range.
        assert_eq!(
            ancestor_stock_range(&mms, dev, &ours, &mut cache),
            Some((root.to_path_buf(), at_root))
        );
        // An ancestor on another device ends the climb: that is where the mount stops.
        assert_eq!(ancestor_stock_range(&lib, dev + 1, &ours, &mut cache), None);
        assert_eq!(stock_range_on_dev(root, dev + 1, &ours, STOCK_SCAN_CAP), (None, true));
    }

    #[test]
    fn an_odd_folder_number_names_the_folder_it_was_compared_under() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("fw");
        fs::create_dir_all(root.join("Mms")).unwrap();
        let mut made: Vec<PathBuf> = (0..4).map(|i| root.join(format!("s{i}"))).collect();
        made.iter().for_each(|p| fs::create_dir(p).unwrap());
        made.push(root.join("Mms"));
        // The lowest number of all is ours, so it is outside the others' range on any filesystem.
        let lowest = made.iter().min_by_key(|p| fs::metadata(p).unwrap().ino()).unwrap().clone();
        let says = |ours: PathBuf| {
            let c = check_synth_dir_ino(&[], &[ours]);
            assert_eq!(c.verdict.tag(), "WARN", "{}", c.evidence);
            let want = format!("below every stock directory under {} (", root.display());
            assert!(c.evidence.contains(&want), "{}", c.evidence);
        };
        says(lowest.clone());
        // Alone in its parent: the range comes from further up, and so does the name.
        let parent = made.iter().find(|p| **p != lowest).unwrap();
        fs::rename(&lowest, parent.join("lib")).unwrap();
        says(parent.join("lib"));
    }

    #[test]
    fn a_range_cut_short_by_the_cap_judges_nothing_outside_it() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        for s in ["a", "b", "c", "d"] {
            fs::create_dir(root.join(s)).unwrap();
        }
        let dev = fs::metadata(root).unwrap().dev();
        let (range, complete) = stock_range_on_dev(root, dev, &[], 2);
        assert!(!complete, "four entries, a cap of two");
        assert!(range.is_some(), "what was read still counts");
        assert!(stock_range_on_dev(root, dev, &[], STOCK_SCAN_CAP).1);

        let cut = vec!["/product/app/X ino=90000 dev 35".to_string()];
        let c = synth_dir_verdict(0, 0, &[], &[], &cut);
        assert_eq!(c.verdict.tag(), "UNMEASURED", "{}", c.evidence);
        assert!(c.evidence.contains("read only up to 20000 entries"), "{}", c.evidence);
        let c = synth_dir_verdict(1, 0, &[], &[], &cut);
        assert_eq!(c.verdict.tag(), "UNMEASURED", "not a WARN: {}", c.evidence);
        assert!(c.evidence.starts_with("1 parent(s) clean, but 1 synthesized dir(s) sat outside"));
    }

    #[test]
    fn the_pm_open_probe_compares_bytes_not_only_the_size() {
        let d = tempfile::tempdir().unwrap();
        let read = |name: &str, body: &[u8]| {
            let p = d.path().join(name);
            std::fs::write(&p, body).unwrap();
            size_and_ends(std::fs::File::open(&p).unwrap()).unwrap()
        };
        let ours: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let mut stock = ours.clone();
        *stock.last_mut().unwrap() ^= 0xff;
        assert_ne!(read("ours.apk", &ours), read("stock.apk", &stock), "same size, other bytes");
        let mut head = ours.clone();
        head[0] ^= 0xff;
        assert_ne!(read("ours.apk", &ours), read("head.apk", &head));
        assert_eq!(read("a.apk", &ours), read("b.apk", &ours));

        let (len, bytes) = read("small", b"abc");
        assert_eq!((len, bytes.as_slice()), (3, &b"abc"[..]));
        let mid: Vec<u8> = (0..5000u32).map(|i| (i % 7) as u8).collect();
        assert_eq!(read("mid", &mid), (5000, mid.clone()), "no byte is read twice");
    }

    #[test]
    fn a_measured_xattr_disagreement_is_reported_even_when_nothing_was_hidden() {
        let who = "uid 10384 (hidden)";
        let c = xattr_verdict(who, 40, [0, 3, 0, 0, 0], None, &[]);
        assert_eq!(c.verdict.tag(), "WARN", "{}", c.evidence);
        assert!(c.evidence.contains("3 of 40"), "{}", c.evidence);

        assert_eq!(xattr_verdict(who, 40, [0, 0, 5, 0, 0], None, &[]).verdict.tag(), "PASS");
        assert_eq!(xattr_verdict(who, 40, [0, 2, 5, 0, 0], None, &[]).verdict.tag(), "WARN");
        assert_eq!(xattr_verdict(who, 40, [1, 2, 5, 0, 0], None, &[]).verdict.tag(), "FAIL");
    }

    #[test]
    fn a_hidden_app_served_the_modules_bytes_is_not_a_pass() {
        let who = "uid 10384 (hidden)";
        let same = ["/system/etc/hosts".to_string()];
        let c = xattr_verdict(who, 40, [0, 0, 5, 0, 2], None, &same);
        assert_eq!(c.verdict.tag(), "WARN", "{}", c.evidence);
        assert!(c.evidence.contains("2 opened with the bytes root sees"), "{}", c.evidence);
        assert!(c.evidence.contains("/system/etc/hosts and 1 more"), "{}", c.evidence);
    }

    #[test]
    fn only_an_engine_from_1_36_18_on_takes_over_app_files() {
        for old in [None, Some("1.36.17"), Some("1.36.9"), Some("odd")] {
            assert!(app_files_stay(old), "{old:?}");
        }
        for new in ["1.36.18", "1.36.20", "1.37"] {
            assert!(!app_files_stay(Some(new)), "{new}");
        }
    }

    #[test]
    fn the_phone_makers_own_file_mounts_are_a_note() {
        let odm = "70 58 254:5 / /odm ro,relatime - erofs /dev/block/dm-5 ro,seclabel\n\
                   71 70 254:5 /overlay/prj_1/x.cnt /odm/firmware/x.cnt ro - erofs /dev/block/dm-5 ro,seclabel\n";
        let row = |mi: &str| foreign_mount_row(&crate::absorb::parse_mountinfo(mi));
        let c = row(odm);
        assert_eq!(c.verdict, Verdict::Note, "{}", c.evidence);
        assert!(c.evidence.contains("/odm/firmware/x.cnt"), "{}", c.evidence);
        assert_eq!(row(odm.lines().next().unwrap()).verdict, Verdict::Pass);
        let module = format!("{odm}73 58 8:9 /x /product/etc/y rw - ext4 /dev/block/sda9 rw,seclabel\n");
        assert_eq!(row(&module).verdict, Verdict::Fail);
    }

    #[test]
    fn unchanged_copies_of_rom_files_are_no_warning_once_hiding_is_shown_to_work() {
        let v = |n, r| xattr_verdict("uid 10384 (hidden)", 40, n, Some(r), &[]);
        // GT8 Pro: 19 unchanged copies beside files kept from the app, or seen as stock.
        let c = v([0, 0, 5, 0, 0], [19, 0]);
        assert_eq!(c.verdict.tag(), "PASS", "{}", c.evidence);
        assert!(c.evidence.contains("19 are the same as the ROM's own"), "{}", c.evidence);
        assert_eq!(v([0; 5], [19, 21]).verdict.tag(), "N/A");
        // Nothing at all kept from the app: hiding may not work.
        assert_eq!(v([0; 5], [2, 0]).verdict.tag(), "WARN");
        // An added file the app can read, even one.
        assert_eq!(v([0, 0, 0, 0, 1], [0, 0]).verdict.tag(), "WARN");
        assert_eq!(v([0, 0, 5, 0, 1], [19, 21]).verdict.tag(), "WARN");
    }

    #[test]
    fn accepting_one_kind_of_xattr_warning_leaves_the_others() {
        let id = |n, r| xattr_verdict("uid 10384 (hidden)", 40, n, Some(r), &[]).id;
        let ids = [id([0; 5], [2, 0]), id([0, 0, 5, 0, 1], [0, 0]), id([0, 3, 5, 0, 0], [0, 0])];
        assert!(ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2], "{ids:?}");
        assert_eq!(id([0; 5], [2, 0]), id([0; 5], [9, 0]), "a count is no part of it");
    }

    #[test]
    fn lines_that_match_no_warning_are_named() {
        let warn = || soft(N_SYNTH_DIR_INO, "e".into(), "o");
        let failed = || fail(N_ZERO_MOUNT, "e".into(), "o");
        let acc = accepted_rows(Some("synthesized-dir-inode-range\nzero-mount-posture\ntypo\n"));
        let mut v = vec![warn(), failed()];
        let rows = apply_accepted(&mut v, &acc, true);
        assert_eq!(rows.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(), ["synthesized-dir-inode-range"]);
        assert!(v.iter().any(|c| c.verdict == Verdict::Fail), "a FAIL cannot be accepted");
        let unused = v.iter().find(|c| c.id == "accepted-line-without-a-warning").unwrap();
        assert!(unused.evidence.ends_with("zero-mount-posture, typo"), "{}", unused.evidence);
        let mut v = vec![warn()];
        apply_accepted(&mut v, &acc, false);
        assert!(!v.iter().any(|c| c.id == "accepted-line-without-a-warning"), "only half the rows ran");
    }

    #[test]
    fn one_unedited_hosts_file_is_a_note() {
        let v = |n, r| xattr_verdict("uid 10384 (hidden)", 1, n, r, &[]);
        assert_eq!(v([0; 5], Some([1, 0])).verdict.tag(), "NOTE");
        assert_eq!(v([0, 0, 0, 1, 0], Some([1, 0])).verdict.tag(), "UNMEASURED", "one could not be opened");
        assert_eq!(v([0, 0, 0, 0, 1], None).verdict.tag(), "UNMEASURED", "an engine that does not say");
    }

    #[test]
    fn a_big_file_is_sampled_not_read_whole() {
        let d = tempfile::tempdir().unwrap();
        let (a, b, c) = (d.path().join("a"), d.path().join("b"), d.path().join("c"));
        let mut bytes = vec![7u8; 9 << 20];
        std::fs::write(&a, &bytes).unwrap();
        bytes[1] ^= 1;
        std::fs::write(&b, &bytes).unwrap();
        bytes[1] ^= 1;
        bytes[(9 << 20) - 1] ^= 1;
        std::fs::write(&c, &bytes).unwrap();
        let fp = |p: &Path| fingerprint(std::fs::File::open(p).unwrap()).unwrap();
        assert_ne!(fp(&a), fp(&b), "the head is sampled");
        assert_ne!(fp(&a), fp(&c), "and the tail");
        assert_eq!(fp(&a), fp(&a));
        assert!(fingerprint(std::fs::File::open("/dev/zero").unwrap()).is_none());
    }

    #[test]
    fn a_same_size_patch_in_the_middle_is_not_the_same_file() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        let mut bytes = vec![7u8; 64 << 10];
        std::fs::write(&a, &bytes).unwrap();
        bytes[32 << 10] ^= 1;
        std::fs::write(&b, &bytes).unwrap();
        let fp = |p: &Path| fingerprint(std::fs::File::open(p).unwrap()).unwrap();
        assert_ne!(fp(&a), fp(&b));
        assert_eq!(size_and_ends(std::fs::File::open(&a).unwrap()), size_and_ends(std::fs::File::open(&b).unwrap()));
        assert_eq!(fp(&a), fp(&a));
    }

    #[test]
    fn nothing_hidden_from_the_app_reads_na_only_when_every_file_opened_as_stock() {
        let who = "uid 10384 (hidden)";
        assert_eq!(xattr_verdict(who, 40, [0, 0, 0, 0, 0], None, &[]).verdict.tag(), "N/A");
        let c = xattr_verdict(who, 40, [0, 0, 0, 2, 0], None, &[]);
        assert_eq!(c.verdict.tag(), "UNMEASURED", "{}", c.evidence);
        assert!(c.evidence.contains("2 failed to open"), "{}", c.evidence);
        assert_eq!(xattr_verdict(who, 40, [0, 0, 0, 0, 1], None, &[]).verdict.tag(), "UNMEASURED");
        assert_eq!(xattr_verdict(who, 40, [0, 0, 0, 0, 2], None, &[]).verdict.tag(), "WARN");
    }

    #[test]
    fn a_bind_from_a_module_dir_still_names_its_module() {
        let mi = "\
25 2 254:81 / /data rw - f2fs /dev/block/dm-81 rw
900 25 254:81 /adb/modules/zygisk_lsposed/bin/dex2oat /apex/com.android.art/bin/dex2oat64 rw - f2fs /dev/block/dm-81 rw
";
        let rows = crate::absorb::parse_mountinfo(mi);
        let roots = crate::absorb::fs_roots(&rows);
        let src = rows
            .iter()
            .filter_map(|r| crate::absorb::source_of(r, &roots))
            .find(|s| s.starts_with("/data/adb"))
            .expect("resolves");
        assert_eq!(
            crate::absorb::module_dir_of(&src).as_deref(),
            Some(Path::new("/data/adb/modules/zygisk_lsposed"))
        );
    }

    #[test]
    fn accepted_rows_are_named_in_the_verdict_and_fail_strict() {
        let warn = soft(N_SYNTH_DIR_INO, "ino=89750657".into(), "a filtered find");
        let id = warn.id.clone();
        let mut v = vec![warn, pass(N_SURFACES, "none".into())];
        apply_accepted(&mut v, &accepted_rows(Some(&format!("{id}\n"))), false);
        let r = crate::check::Report {
            accepted: Vec::new(),
            cache_kept: None,
            ts: 0,
            started_ms: 0,
            sections: vec![crate::check::Section::Device],
            engine: Some(31),
            rules: Some(257),
            directories: Some(40),
            facts: Vec::new(),
            checks: v,
        };
        assert_eq!(r.verdict(), "clean, 1 accepted");
        assert_eq!(r.tally().accepted, 1);
        assert!(r.tally().complete(), "accepting is not the same as not measuring");
    }
}
