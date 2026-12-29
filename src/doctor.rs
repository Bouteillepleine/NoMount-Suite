
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::check::{slug, Check, Fix, Section, Verdict};
use crate::mount::{collect_plan, is_partition_root, PlanEntry, PlanKind};
use crate::nm::{LiveRule, Nm};

const ZYGOTE_FD_ALLOWLISTED: &[&str] = &[
    "system", "product", "vendor", "system_ext", "odm", "apex", "oem",
];

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Error,
    Reboot,
    Unmeasured,
    Warn,
    NotApplicable,
    Info,
}

struct Finding {
    level: Level,
    check: &'static str,
    detail: String,
    // The module a per-module finding is about. Set where the module is known: parsed
    // back out of `detail`, a reworded detail dropped it and the WebUI stopped flagging it.
    // Several are joined with ", ", all of them: the row's id is made of this.
    owner: Option<String>,
}

fn verdict_of(level: &Level) -> Verdict {
    match level {
        Level::Error => Verdict::Fail,
        Level::Reboot => Verdict::Reboot,
        Level::Unmeasured => Verdict::Unmeasured,
        Level::Warn => Verdict::Warn,
        Level::NotApplicable => Verdict::NotApplicable,
        Level::Info => Verdict::Note,
    }
}

#[derive(PartialEq)]
enum GhostSeen {
    Absent,
    // Absent to stat, but some other call answers unlike a name that never existed.
    Unlike(String),
    Visible,
    XattrLeak,
    Unknown,
}

/// The engine's own rule targets, which the ghost sample must not credit to the cloak. A
/// failed list stays an Err: read as an empty set, it credited every engine path to the
/// cloak and reported it verified.
fn engine_targets_of(listed: Result<String>) -> Result<HashSet<PathBuf>> {
    listed.map(|l| crate::nm::parse_list(&l).into_iter().map(|r| r.target).collect())
}

#[derive(Default)]
struct GhostSample {
    attempted: usize,
    // Cloak-only entries that do not exist even for root: left out, not counted as unprobed.
    no_control: usize,
    unknown: usize,
    absent: usize,
    own_absent: usize,
    // Sampled entries no engine rule covers, left-out ones included.
    own_listed: usize,
    visible: Vec<String>,
    leaked: Vec<String>,
    unlike: Vec<String>,
}

fn ghost_sample_findings(
    s: &GhostSample,
    who: &str,
    blocked: impl FnOnce() -> Option<String>,
) -> Vec<Finding> {
    let mut f = Vec::new();
    let probed = s.attempted - s.no_control;
    let left_out = match s.no_control {
        0 => String::new(),
        1 => " 1 listed entry exists for no one here, root included, so it proves nothing and \
              was left out."
            .to_string(),
        n => format!(
            " {n} listed entries exist for no one here, root included, so they prove nothing \
             and were left out."
        ),
    };
    let name = |v: &[String]| v.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if !s.visible.is_empty() {
        f.push(Finding {
            owner: None,
            level: Level::Error,
            check: "ghost cloak over-reaches",
            detail: format!(
                "{} of {probed} sampled path(s) are still visible to {who}: they answer \
                 \"exists\" and \"does not exist\" at once, which is louder than the leak this \
                 closes. Re-run the mount pass: {}",
                s.visible.len(),
                name(&s.visible)
            ),
        });
    }
    if !s.leaked.is_empty() {
        f.push(Finding {
            owner: None,
            level: Level::Warn,
            check: "ghost cloak compiled in but not effective",
            detail: format!(
                "{} of {probed} sampled path(s) hide from `stat` but still leak their label; \
                 the guards are compiled in and not firing on this kernel: {}",
                s.leaked.len(),
                name(&s.leaked)
            ),
        });
    }
    if !s.unlike.is_empty() {
        f.push(Finding {
            owner: None,
            level: Level::Warn,
            check: "ghost cloak answers unlike a missing name",
            detail: format!(
                "{} of {probed} sampled path(s) hide from `stat`, but other calls answer them \
                 differently from a name that never existed in the same directory, so {who} can \
                 still tell they are there: {}",
                s.unlike.len(),
                name(&s.unlike)
            ),
        });
    }
    let clean = s.visible.is_empty() && s.leaked.is_empty() && s.unlike.is_empty();
    if s.unknown > 0 && !clean {
        f.push(Finding {
            owner: None,
            level: Level::Unmeasured,
            check: "ghost cloak only partly sampled",
            detail: format!(
                "{} of {probed} sampled path(s) could not be probed at all, so the finding(s) \
                 above speak for {} path(s), not the whole sample",
                s.unknown,
                probed - s.unknown
            ),
        });
    }
    if !clean {
        return f;
    }
    if s.absent == 0 && s.unknown > 0 {
        // Appended as its own sentence, not folded into the parenthesis: nesting it there made
        // the one line that has to be read unreadable.
        let why = blocked().map(|r| format!(" {r}")).unwrap_or_default();
        f.push(Finding {
            owner: None,
            level: Level::Unmeasured,
            check: "ghost cloak not verified",
            detail: format!(
                "none of the {probed} sampled path(s) could be probed (the test process could \
                 not run), so the cloak was not tested on this kernel. This is not a pass.{why}"
            ),
        });
    } else if s.own_absent == 0 && s.own_listed.saturating_sub(s.no_control) == 0 {
        // Nothing the cloak alone covers exists here, root included: there is no coverage of
        // its own to test, which is not the same as failing to test it.
        f.push(Finding {
            owner: None,
            level: Level::NotApplicable,
            check: "ghost cloak has nothing of its own here",
            detail: format!(
                "every sampled path ({}) is one the engine already hides from {who}, and no \
                 listed path that only the cloak covers exists on this device, so there is \
                 nothing of its own to test. A path in /data/adb/nomount/ghostpaths that no rule \
                 covers is measured here.{left_out}",
                s.absent
            ),
        });
    } else if s.own_absent == 0 {
        f.push(Finding {
            owner: None,
            level: Level::Unmeasured,
            check: "ghost cloak coverage not tested",
            detail: if s.absent > 0 {
                format!(
                    "every sampled path ({}) is one the engine already hides from {who}, so the \
                     cloak's own coverage was not tested: none of its paths that no rule covers \
                     could be checked. This is not a pass.{left_out}",
                    s.absent
                )
            } else {
                format!(
                    "none of the cloak's own paths could be checked on this device, so its \
                     coverage was not tested. This is not a pass.{left_out}"
                )
            },
        });
    } else if s.unknown > 0 {
        f.push(Finding {
            owner: None,
            level: Level::Unmeasured,
            check: "ghost cloak only partly verified",
            detail: format!(
                "{} of {probed} sampled path(s) look exactly like paths that never existed, to \
                 {who}, but {} could not be probed: not a complete answer.{left_out}",
                s.absent, s.unknown
            ),
        });
    } else {
        f.push(Finding {
            owner: None,
            level: Level::Info,
            check: "ghost cloak verified on this kernel",
            detail: format!(
                "{} of {probed} sampled hidden path(s) look exactly like paths that never \
                 existed, to {who}. Measured, not assumed.{left_out}",
                s.absent
            ),
        });
    }
    f
}

const GHOST_ROWS: [&str; 5] = ["stat \"name/\"", "connect", "unlink", "rmdir", "O_CREAT|O_EXCL"];

/// errno of each GHOST_ROWS call on `path` (0 = it succeeded), and which ones ran. unlink,
/// rmdir and the exclusive create would change the tree if they got through, so they only
/// run where this uid cannot write the directory.
unsafe fn ghost_row_errnos(
    path: &std::ffi::CStr,
    slash: &std::ffi::CStr,
    mutate: bool,
) -> ([u32; 5], u32) {
    let err = |r: libc::c_int| -> u32 {
        if r >= 0 {
            0
        } else {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0).unsigned_abs()
        }
    };
    let (mut out, mut ran) = ([0u32; 5], 1u32);
    let mut st: libc::stat = std::mem::zeroed();
    out[0] = err(libc::stat(slash.as_ptr(), &mut st));
    let b = path.to_bytes();
    let mut sa: libc::sockaddr_un = std::mem::zeroed();
    if b.len() < sa.sun_path.len() {
        sa.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (d, c) in sa.sun_path.iter_mut().zip(b) {
            *d = *c as libc::c_char;
        }
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd >= 0 {
            let len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
            out[1] = err(libc::connect(fd, (&sa as *const libc::sockaddr_un).cast(), len));
            libc::close(fd);
            ran |= 2;
        }
    }
    if mutate {
        out[2] = err(libc::unlink(path.as_ptr()));
        out[3] = err(libc::rmdir(path.as_ptr()));
        let fd = libc::open(
            path.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
            0o600,
        );
        out[4] = err(fd);
        if fd >= 0 {
            libc::close(fd);
        }
        ran |= 0b11100;
    }
    (out, ran)
}

fn errno_word(e: u32) -> String {
    let name = match e as i32 {
        0 => "success",
        libc::ENOENT => "ENOENT",
        libc::EACCES => "EACCES",
        libc::EPERM => "EPERM",
        libc::EEXIST => "EEXIST",
        libc::ENOTDIR => "ENOTDIR",
        libc::EISDIR => "EISDIR",
        libc::ENOTEMPTY => "ENOTEMPTY",
        libc::EROFS => "EROFS",
        libc::ELOOP => "ELOOP",
        libc::EBUSY => "EBUSY",
        libc::ECONNREFUSED => "ECONNREFUSED",
        libc::EPROTOTYPE => "EPROTOTYPE",
        _ => return format!("errno {e}"),
    };
    name.to_string()
}

fn unlike_rows(ran: u32, hidden: &[u32], never: &[u32]) -> Vec<String> {
    GHOST_ROWS
        .iter()
        .enumerate()
        .filter(|(i, _)| ran & (1 << i) != 0 && hidden[*i] != never[*i])
        .map(|(i, row)| {
            format!("{row} {} vs {}", errno_word(hidden[i]), errno_word(never[i]))
        })
        .collect()
}

/// A name beside `p` that does not exist, root included: the control the ghost rows are
/// compared against.
fn never_name_beside(p: &Path) -> Option<PathBuf> {
    use std::io::Read;
    let mut b = [0u8; 8];
    fs::File::open("/dev/urandom").ok()?.read_exact(&mut b).ok()?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let n = p.parent()?.join(format!(".{hex}"));
    matches!(fs::symlink_metadata(&n), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        .then_some(n)
}

fn ghost_seen_by(uid: u32, path: &Path, never: Option<&Path>) -> GhostSeen {
    use std::os::unix::ffi::OsStrExt;
    let c = |p: &Path, tail: &[u8]| {
        std::ffi::CString::new([p.as_os_str().as_bytes(), tail].concat()).ok()
    };
    let (Some(cpath), Some(cslash)) = (c(path, b""), c(path, b"/")) else {
        return GhostSeen::Unknown;
    };
    let never = never.and_then(|n| Some((c(n, b"")?, c(n, b"/")?)));
    let dir = path.parent().and_then(|d| c(d, b""));
    let Ok(attr) = std::ffi::CString::new("security.selinux") else {
        return GhostSeen::Unknown;
    };
    const ABSENT: u32 = 0;
    const VISIBLE: u32 = 1;
    const XLEAK: u32 = 2;
    const UNKNOWN: u32 = 3;
    let seen = crate::audit::probe_as_uid(uid, || unsafe {
        let mut out = [0u32; 12];
        let mut st: libc::stat = std::mem::zeroed();
        if libc::lstat(cpath.as_ptr(), &mut st) == 0 {
            out[0] = VISIBLE;
            return out;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
            out[0] = UNKNOWN;
            return out;
        }
        let mut buf = [0u8; 256];
        let n = libc::lgetxattr(
            cpath.as_ptr(),
            attr.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        );
        if n >= 0 {
            out[0] = XLEAK;
            return out;
        }
        if let (Some((np, ns)), Some(d)) = (&never, &dir) {
            let mutate = libc::access(d.as_ptr(), libc::W_OK) != 0;
            let (h, hr) = ghost_row_errnos(&cpath, &cslash, mutate);
            let (v, vr) = ghost_row_errnos(np, ns, mutate);
            out[1] = hr & vr;
            out[2..7].copy_from_slice(&h);
            out[7..12].copy_from_slice(&v);
        }
        out
    });
    match seen {
        Ok(o) if o[0] == ABSENT => {
            let rows = unlike_rows(o[1], &o[2..7], &o[7..12]);
            if rows.is_empty() {
                GhostSeen::Absent
            } else {
                GhostSeen::Unlike(rows.join(", "))
            }
        }
        Ok(o) if o[0] == VISIBLE => GhostSeen::Visible,
        Ok(o) if o[0] == XLEAK => GhostSeen::XattrLeak,
        _ => GhostSeen::Unknown,
    }
}

fn hidden_uid_label(uid: u32, redact: bool) -> String {
    if redact {
        "a hidden app".to_string()
    } else {
        format!("hidden uid {uid}")
    }
}

fn parse_ghost_tables(txt: &str) -> (Vec<PathBuf>, Vec<u32>) {
    let mut paths = Vec::new();
    let mut uids = Vec::new();
    for line in txt.lines() {
        let line = line.trim();
        if let Some(p) = line.strip_prefix("p ") {
            if p.starts_with('/') {
                paths.push(PathBuf::from(p));
            }
        } else if let Some(u) = line.strip_prefix("u ") {
            if let Ok(v) = u.trim().parse::<u32>() {
                uids.push(v);
            }
        }
    }
    (paths, uids)
}

fn first_child(dir: &Path) -> Option<PathBuf> {
    let mut names: Vec<_> = std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path()).collect();
    names.sort();
    names.into_iter().next()
}

/// `c <uid>` rows: the uid-conceal table the kernel lists after the ghost tables.
fn ghost_conceal_rows(txt: &str) -> usize {
    txt.lines()
        .filter_map(|l| l.trim().strip_prefix("c "))
        .filter(|u| u.trim().parse::<u32>().is_ok())
        .count()
}

fn partition_of(p: &Path) -> Option<String> {
    p.components()
        .nth(1)
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
}

fn reconcile_plan_and_live(
    plan: &[PlanEntry],
    live: &[LiveRule],
    durable: Option<&HashSet<PathBuf>>,
    absorbed: Option<&HashSet<PathBuf>>,
    boot_tried: &HashSet<(char, PathBuf, PathBuf)>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let planned: HashMap<&Path, &PlanEntry> = plan
        .iter()
        .filter(|e| e.kind != PlanKind::Bind)
        .map(|e| (e.target.as_path(), e))
        .collect();
    // A scoped rule is uid 0 too, but the Suite writes one only under apkscope on a target
    // it absorbed. Any other is another writer's (Morphe, `vfs add --uid-excluded`), which
    // reload leaves alone, so it is neither extra nor something reload would prune.
    let global: HashMap<&Path, &LiveRule> = live
        .iter()
        .filter(|r| r.uid == 0 && r.kind != crate::nm::LiveKind::VirtualDir)
        .filter(|r| !r.scoped || absorbed.is_some_and(|a| a.contains(&r.target)))
        .map(|r| (r.target.as_path(), r))
        .collect();

    let mut missing: Vec<String> = Vec::new();
    let mut missing_of: BTreeSet<&str> = BTreeSet::new();
    let mut boot_failed_of: BTreeSet<&str> = BTreeSet::new();
    let mut wrong: Vec<String> = Vec::new();
    // Reload leaves these to the boot pass, so "run reload" would be the wrong advice.
    let mut at_boot: Vec<String> = Vec::new();
    // ...unless this boot's pass already tried them: a reboot then retries what failed.
    let mut boot_failed: Vec<String> = Vec::new();
    for (t, e) in &planned {
        if crate::mount::deferred_to_boot(t) {
            let up = match global.get(t) {
                Some(r) => match (e.kind, r.kind) {
                    (PlanKind::Inject, crate::nm::LiveKind::Inject) => {
                        r.source.as_deref() == Some(e.source.as_path())
                    }
                    (PlanKind::Whiteout, crate::nm::LiveKind::Whiteout) => true,
                    _ => false,
                },
                None => false,
            };
            if !up {
                let row = format!("{} (from {})", t.display(), e.module);
                let tried = crate::mount::boot_kind(e.kind)
                    .is_some_and(|k| boot_tried.contains(&(k, t.to_path_buf(), e.source.clone())));
                if tried {
                    boot_failed.push(row);
                    boot_failed_of.insert(&e.module);
                } else {
                    at_boot.push(row);
                }
            }
            continue;
        }
        match global.get(t) {
            None => {
                missing.push(format!("{} (from {})", t.display(), e.module));
                missing_of.insert(&e.module);
            }
            Some(r) => {
                let agrees = match (e.kind, r.kind) {
                    (PlanKind::Inject, crate::nm::LiveKind::Inject) => {
                        r.source.as_deref() == Some(e.source.as_path())
                    }
                    (PlanKind::Whiteout, crate::nm::LiveKind::Whiteout) => true,
                    _ => false,
                };
                if !agrees {
                    wrong.push(format!(
                        "{} (plan: {} from {}; live: {})",
                        t.display(),
                        match e.kind {
                            PlanKind::Whiteout => "whiteout".to_string(),
                            _ => e.source.display().to_string(),
                        },
                        e.module,
                        match (&r.kind, &r.source) {
                            (crate::nm::LiveKind::Inject, Some(s)) => s.display().to_string(),
                            (k, _) => format!("{k:?}"),
                        }
                    ));
                }
            }
        }
    }

    let extra: Option<Vec<String>> = match (durable, absorbed) {
        (Some(d), Some(a)) => Some(
            global
                .iter()
                .filter(|(t, _)| {
                    !planned.contains_key(*t) && !d.contains(**t) && !a.contains(**t)
                })
                .filter(|(t, _)| {
                    if crate::mount::deferred_to_boot(t) {
                        at_boot.push(format!("{} (no longer planned)", t.display()));
                        return false;
                    }
                    true
                })
                .map(|(t, r)| match (&r.kind, &r.source) {
                    (crate::nm::LiveKind::Inject, Some(s)) => {
                        format!("{} -> {}", t.display(), s.display())
                    }
                    _ => format!("{} (whiteout)", t.display()),
                })
                .collect(),
        ),
        _ => None,
    };

    let name = |v: &[String]| -> String {
        let shown: Vec<&str> = v.iter().take(5).map(String::as_str).collect();
        let more = v.len().saturating_sub(shown.len());
        format!(
            "{}{}",
            shown.join(", "),
            if more > 0 { format!(", and {more} more") } else { String::new() }
        )
    };
    let modules = |of: BTreeSet<&str>| Some(of.into_iter().collect::<Vec<_>>().join(", "));
    if !missing.is_empty() {
        missing.sort();
        out.push(Finding {
            owner: modules(missing_of),
            level: Level::Warn,
            check: NOT_LIVE,
            detail: format!(
                "{} rule(s) the plan describes are not in the engine, so those files are not \
                 being served -- the stock ROM version is what apps see. Run `nomount reload`; \
                 if they do not come back, the add failed. {}",
                missing.len(),
                name(&missing)
            ),
        });
    }
    if !wrong.is_empty() {
        wrong.sort();
        out.push(Finding {
            owner: None,
            level: Level::Error,
            check: "live rule disagrees with the plan",
            detail: format!(
                "{} live rule(s) name a different source or kind than the plan resolves for the \
                 same path, so the content being served is not the content the module set \
                 implies. Run `nomount reload`. {}",
                wrong.len(),
                name(&wrong)
            ),
        });
    }
    if !at_boot.is_empty() {
        at_boot.sort();
        out.push(Finding {
            owner: None,
            level: Level::Reboot,
            check: "my_* changes wait for the next boot",
            detail: format!(
                "{} my_* rule(s) differ from the plan. Reload leaves my_* paths to the boot \
                 pass, so they change at the next reboot. {}",
                at_boot.len(),
                name(&at_boot)
            ),
        });
    }
    if !boot_failed.is_empty() {
        boot_failed.sort();
        out.push(Finding {
            owner: modules(boot_failed_of),
            level: Level::Warn,
            check: "my_* rule the boot pass could not apply",
            detail: format!(
                "{} my_* rule(s) were planned this boot but are not live, so apps see the stock \
                 file. boot.log names the failure; the next boot retries them. {}",
                boot_failed.len(),
                name(&boot_failed)
            ),
        });
    }
    match extra {
        Some(mut e) if !e.is_empty() => {
            e.sort();
            out.push(Finding {
                owner: None,
                level: Level::Warn,
                check: "live rule the plan cannot account for",
                detail: format!(
                    "{} rule(s) are live that no enabled module, durable whiteout or absorbed \
                     mount explains -- a hand-written `nomount vfs add`, or a leftover from a \
                     module removed without a reload. `nomount reload` prunes them. {}",
                    e.len(),
                    name(&e)
                ),
            });
        }
        None => {
            out.push(Finding {
                owner: None,
                level: Level::Unmeasured,
                check: "live rules not fully accounted for",
                detail: "the durable whiteout list or the absorbed-rule record could not be \
                         read, so live rules were checked for missing entries only -- an extra \
                         rule would not have been reported."
                    .to_string(),
            });
        }
        _ => {}
    }
    out
}

fn expansions_by_marker(plan: &[PlanEntry]) -> Vec<(&Path, &str, usize)> {
    let mut by: HashMap<&Path, (&str, usize)> = HashMap::new();
    for e in plan.iter().filter(|e| e.kind == PlanKind::Whiteout) {
        let slot = by.entry(e.source.as_path()).or_insert((e.module.as_str(), 0));
        slot.1 += 1;
    }
    let mut v: Vec<(&Path, &str, usize)> =
        by.into_iter().map(|(m, (module, n))| (m, module, n)).collect();
    v.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(b.0)));
    v
}

fn expansion_level(count: usize) -> Option<Level> {
    match count {
        0..=49 => None,
        _ => Some(Level::Info),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Incompat {
    RomWrite,
    MagiskMirror,
    ImageBacked,
    SelfMount,
}

impl Incompat {
    fn level(self) -> Level {
        match self {
            Incompat::RomWrite | Incompat::MagiskMirror => Level::Warn,
            Incompat::ImageBacked | Incompat::SelfMount => Level::Info,
        }
    }

    fn check(self) -> &'static str {
        match self {
            Incompat::RomWrite => "writes into a ROM partition",
            Incompat::MagiskMirror => "needs Magisk's mirror",
            Incompat::ImageBacked => "image-backed or chroot module",
            Incompat::SelfMount => "bind-mounts its own content",
        }
    }

    fn explain(self) -> &'static str {
        match self {
            Incompat::RomWrite =>
                "ROM paths are served read-only, so this write fails silently. Expect that \
                 feature not to work.",
            Incompat::MagiskMirror =>
                "KernelSU has no Magisk mirror, so this read returns nothing with or without \
                 NoMount.",
            Incompat::ImageBacked =>
                "redirection cannot make a block device appear, so the module keeps its own \
                 mount and the mount checks report it correctly.",
            Incompat::SelfMount =>
                "mounts over a ROM path instead of shipping a tree, so the mount is real and \
                 app-readable. Absorb can take it over after zygote only when the mount has a \
                 source it can read; a tmpfs serving content has nothing to re-serve, and that \
                 one stays visible for as long as the module is installed.",
        }
    }
}

fn rom_path_vars(script: &str) -> std::collections::HashMap<String, String> {
    const PARTS: &[&str] = crate::pmcache::ROM_PARTITIONS;
    let mut out = std::collections::HashMap::new();
    let mut other: HashSet<String> = HashSet::new();
    for line in script.lines() {
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        let Some(eq) = t.find('=') else { continue };
        let name = &t[..eq];
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let val = t[eq + 1..].trim().trim_matches(['"', '\'']);
        if PARTS.iter().any(|p| val.starts_with(&format!("/{p}/"))) {
            out.insert(name.to_string(), val.to_string());
        } else if !val.is_empty() {
            other.insert(name.to_string());
        }
    }
    // Also set to something else: nobody can say which one a later line means.
    out.retain(|n, _| !other.contains(n));
    out
}

fn expand_rom_vars(line: &str, vars: &std::collections::HashMap<String, String>) -> String {
    let mut names: Vec<&String> = vars.keys().collect();
    names.sort_by_key(|n| std::cmp::Reverse(n.len()));
    let mut acc = line.to_string();
    for n in names {
        let v = &vars[n];
        acc = acc.replace(&format!("${{{n}}}"), v);
        // A bare $NAME ends where a name character stops, so $F must not eat the
        // F of $FI_DEX. Without this a one-letter variable rewrites every longer
        // name sharing its prefix and the line reads as a ROM path.
        let pat = format!("${n}");
        let mut out = String::with_capacity(acc.len());
        let mut rest = acc.as_str();
        while let Some(at) = rest.find(&pat) {
            let after = &rest[at + pat.len()..];
            let continues =
                matches!(after.chars().next(), Some(c) if c.is_ascii_alphanumeric() || c == '_');
            out.push_str(&rest[..at]);
            out.push_str(if continues { pat.as_str() } else { v.as_str() });
            rest = after;
        }
        out.push_str(rest);
        acc = out;
    }
    acc
}

/// `/odm/etc/foo` yes, `/data/adb/asb/odm_patched` no. A ROM root only counts when it
/// starts a path component and ends one, or the scratch directories modules name after
/// a partition would read as the partition itself.
fn mentions_rom_root(t: &str) -> bool {
    const PARTS: &[&str] = crate::pmcache::ROM_PARTITIONS;
    let b = t.as_bytes();
    PARTS.iter().any(|p| {
        let needle = format!("/{p}");
        t.match_indices(&needle).any(|(at, _)| {
            let before = at == 0 || !(b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_');
            let after = matches!(b.get(at + needle.len()), None | Some(b'/' | b'"' | b'\'' | b' '));
            before && after
        })
    })
}

/// The per-line classifier needs a literal ROM path on the mount line. Real modules
/// rarely write one: `mount --bind "$upper" "$target"` inside a `find` loop, or
/// `mount --bind "$1" "$2"` in a helper, resolves only at runtime, so a module that
/// mounts over half of /odm reads as mounting nothing at all.
///
/// Fall back to the script as a whole. An un-umounted bind whose target cannot be
/// resolved, in a script that names a ROM partition somewhere else, is the same
/// finding with its evidence one line further away - so report the mount line and
/// let the reader judge. Requiring the ROM mention keeps a module that binds purely
/// inside /data out of it.
fn unresolved_rom_self_mount(body: &str, vars: &HashMap<String, String>) -> Option<String> {
    const BINDS: &[&str] = &["--bind", "--rbind", "-o bind", "-o rbind", "-t overlay"];
    let mut candidate: Option<String> = None;
    let mut names_rom = false;
    for line in body.lines() {
        let t = line.trim();
        if t.starts_with('#') || t.is_empty() {
            continue;
        }
        if mentions_rom_root(t) {
            names_rom = true;
        }
        if candidate.is_some() || t.contains("command -v") {
            continue;
        }
        // Already visible to the line classifier: leave it to say so.
        if classify_incompat_line(&expand_rom_vars(t, vars)).is_some() {
            continue;
        }
        let Some(bind_at) = BINDS.iter().filter_map(|m| t.rfind(m)).max() else { continue };
        if t.rfind("umount").is_some_and(|u| u > bind_at) {
            continue;
        }
        let mounts = t.match_indices("mount").any(|(at, _)| {
            at == 0 || !(b_at(t, at - 1).is_ascii_alphanumeric() || b_at(t, at - 1) == b'_')
        });
        if mounts {
            candidate = Some(t.chars().take(90).collect());
        }
    }
    if names_rom {
        candidate
    } else {
        None
    }
}

fn b_at(s: &str, i: usize) -> u8 {
    s.as_bytes()[i]
}

/// `[ -e "$(magisk --path)/.magisk/mirror/x" ]`: the script asks whether there is a mirror and
/// has another way when there is none. Not when the same line then stops the script.
fn tests_for_a_mirror(t: &str) -> bool {
    t.split("[ ").skip(1).any(|c| {
        let (test, after) = c.split_once(" ]").unwrap_or((c, ""));
        let there = test.trim_start_matches("! ");
        let without = match (there == test, after.split_once("||"), after.split_once("else ")) {
            (true, Some((_, no)), _) | (true, None, Some((_, no))) => no,
            (true, None, None) => "",
            (false, _, Some((no, _))) | (false, Some((no, _)), None) => no,
            (false, None, None) => after,
        };
        there.starts_with('-') && there.contains("mirror/") && !stops_the_script(without)
    })
}

/// The commands on one line of a script. A separator in quotes or in a comment does not count.
fn commands(line: &str) -> Vec<&str> {
    let (mut out, mut from, mut quote, mut prev) = (Vec::new(), 0, None, ' ');
    let mut chars = line.char_indices();
    while let Some((at, c)) = chars.next() {
        match quote {
            Some(q) if q == c => quote = None,
            Some('\'') => {}
            _ if c == '\\' => {
                chars.next();
            }
            Some(_) => {}
            None if matches!(c, '"' | '\'') => quote = Some(c),
            None if c == '#' && matches!(prev, ' ' | '\t' | ';' | '&' | '|') => {
                out.push(&line[from..at]);
                return out;
            }
            None if matches!(c, ';' | '&' | '|') => {
                out.push(&line[from..at]);
                from = at + 1;
            }
            None => {}
        }
        prev = c;
    }
    out.push(&line[from..]);
    out
}

/// Whether one of these commands is `exit` or `abort`.
fn stops_the_script(line: &str) -> bool {
    commands(line).iter().any(|c| {
        let mut words = c.split_whitespace().skip_while(|w| matches!(*w, "then" | "else" | "do" | "{"));
        matches!(words.next(), Some("exit" | "abort"))
    })
}

/// The ROM paths a line names, without quotes and redirections.
fn rom_words(t: &str) -> Vec<&str> {
    t.split([' ', '\t', '"', '\'', '>', '<', ';'])
        .filter(|w| crate::pmcache::ROM_PARTITIONS.iter().any(|p| w.starts_with(&format!("/{p}/"))))
        .collect()
}

/// The first line of each kind in a module's script.
fn classify_script(body: &str, vars: &HashMap<String, String>) -> Vec<(Incompat, String)> {
    let mut out: Vec<(Incompat, String)> = Vec::new();
    // Folders the script covered with a tmpfs of its own: a write there works.
    let mut own_tmpfs: Vec<String> = Vec::new();
    for line in body.lines() {
        let t = line.trim();
        if t.starts_with('#') || t.is_empty() {
            continue;
        }
        let full = expand_rom_vars(t, vars);
        let words = rom_words(&full);
        if full.starts_with("umount ") {
            let umounts = commands(&full).into_iter().filter(|c| c.trim_start().starts_with("umount "));
            let gone: Vec<&str> = umounts.flat_map(rom_words).collect();
            own_tmpfs.retain(|d| !gone.iter().any(|w| w.trim_end_matches('/') == d));
        }
        if full.contains("mount -t tmpfs") {
            own_tmpfs.extend(words.first().map(|w| w.trim_end_matches('/').to_string()));
        }
        let Some(k) = classify_incompat_line(&full) else { continue };
        let on_tmpfs = !words.is_empty()
            && words.iter().all(|w| own_tmpfs.iter().any(|d| Path::new(w).starts_with(d)));
        if (k == Incompat::RomWrite && on_tmpfs) || out.iter().any(|(seen, _)| *seen == k) {
            continue;
        }
        out.push((k, t.chars().take(90).collect()));
    }
    out
}

fn classify_incompat_line(t: &str) -> Option<Incompat> {
    const PARTS: &[&str] = crate::pmcache::ROM_PARTITIONS;
    let t = match t.find(" #") {
        Some(at)
            if t[..at].matches('"').count().is_multiple_of(2)
                && t[..at].matches('\'').count().is_multiple_of(2) =>
        {
            t[..at].trim_end()
        }
        _ => t,
    };
    let probeless = {
        let mut acc = t.to_string();
        for pfx in ["command -v ", "command -V ", "which ", "type -p ", "hash "] {
            while let Some(at) = acc.find(pfx) {
                let rest = &acc[at + pfx.len()..];
                let cut = rest.find(char::is_whitespace).unwrap_or(rest.len());
                acc = format!("{}{}", &acc[..at], &rest[cut..]);
            }
        }
        acc
    };
    let last_path_tok = t
        .replace(['"', '\''], " ")
        .split_whitespace()
        .rfind(|w| w.starts_with('/') || w.starts_with('$'))
        .map(str::to_string);
    let rom_is_source = match &last_path_tok {
        Some(dst) => !PARTS.iter().any(|p| dst.starts_with(&format!("/{p}/"))),
        None => false,
    };
    let removes = t.starts_with("rm ") || t.contains(" rm ");
    let writes_otherwise = ["mkdir ", "sed -i", "install ", "dd "]
        .iter()
        .any(|v| t.starts_with(v) || t.contains(&format!(" {v}")));
    let redirects_into_rom = t.match_indices('>').any(|(at, _)| {
        let rest = t[at + 1..].trim_start_matches('>').trim_start();
        let tok = rest.split_whitespace().next().unwrap_or("");
        PARTS.iter().any(|p| tok.starts_with(&format!("/{p}/")))
    });
    let uses_an_image_tool = {
        let in_command_context = |hay: &str| -> Vec<bool> {
            let (mut dq, mut sq, mut depth) = (false, false, 0usize);
            let b: Vec<char> = hay.chars().collect();
            let mut out = Vec::with_capacity(b.len());
            let mut i = 0;
            while i < b.len() {
                out.push(!(dq || sq) || depth > 0);
                match b[i] {
                    '\\' => {
                        out.push(!(dq || sq) || depth > 0);
                        i += 2;
                        continue;
                    }
                    '\'' if !dq => sq = !sq,
                    '"' if !sq => dq = !dq,
                    '$' if !sq && b.get(i + 1) == Some(&'(') => depth += 1,
                    ')' if !sq && depth > 0 => depth -= 1,
                    _ => {}
                }
                i += 1;
            }
            out.resize(b.len() + 1, !(dq || sq) || depth > 0);
            out
        };
        let ctx = in_command_context(&probeless);
        let at_word_start = |hay: &str, needle: &str| {
            hay.match_indices(needle).any(|(at, _)| {
                let char_idx = hay[..at].chars().count();
                if !ctx.get(char_idx).copied().unwrap_or(true) {
                    return false;
                }
                at == 0
                    || hay[..at].chars().next_back().is_some_and(|c| {
                        c.is_whitespace() || c == '(' || c == ';' || c == '`' || c == '/'
                    })
            })
        };
        ["losetup", "mount -o loop", "mkfs.ext4", "chroot ", "proot ", "nsenter", "unshare "]
            .iter()
            .any(|n| at_word_start(&probeless, n))
    };
    let binds_without_a_later_umount = {
        let last_bind = ["--bind", "--rbind", "-o bind", "-o rbind", "-t overlay"]
            .iter()
            .filter_map(|m| probeless.rfind(m))
            .max();
        match (last_bind, probeless.rfind("umount")) {
            (Some(b), Some(u)) => u < b,
            (Some(_), None) => true,
            _ => false,
        }
    };
    let writes_into_rom = redirects_into_rom
        || ((removes || writes_otherwise
            || ["cp ", "mv ", "ln ", "touch "].iter().any(|v| t.contains(v)))
        && !rom_is_source
        && PARTS.iter().any(|p| t.contains(&format!(" /{p}/"))))
        || (t.contains("remount")
            && PARTS.iter().any(|p| {
                t.contains(&format!(" /{p} "))
                    || t.contains(&format!(" /{p}/ "))
                    || t.ends_with(&format!(" /{p}"))
                    || t.ends_with(&format!(" /{p}/"))
            }));
    if writes_into_rom {
        Some(Incompat::RomWrite)
    } else if tests_for_a_mirror(t) {
        None
    } else if t.contains(".magisk/mirror/")
        || (t.contains("MAGISKTMP") && t.contains("/mirror/"))
        || t.contains("mirror/system")
        || t.contains("mirror/vendor")
    {
        Some(Incompat::MagiskMirror)
    } else if uses_an_image_tool {
        Some(Incompat::ImageBacked)
    } else if binds_without_a_later_umount
        && (probeless.contains("--bind")
            || probeless.contains("--rbind")
            || probeless.contains("-o bind")
            || probeless.contains("-o rbind")
            || probeless.contains("-t overlay"))
        && PARTS.iter().any(|p| {
            let needle = format!("/{p}/");
            probeless.match_indices(&needle).any(|(at, _)| {
                at == 0
                    || probeless[..at]
                        .chars()
                        .next_back()
                        .is_some_and(|c| c.is_whitespace() || c == '"' || c == '\'')
            })
        })
    {
        Some(Incompat::SelfMount)
    } else {
        None
    }
}

fn sourced_scripts(body: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in body.lines() {
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        for kw in [". ", "source ", "sh ", "bash "] {
            let mut from = 0usize;
            while let Some(at) = t[from..].find(kw) {
                let abs = from + at;
                if abs > 0 && !t.as_bytes()[abs - 1].is_ascii_whitespace() {
                    from = abs + kw.len();
                    continue;
                }
                let rest = t[abs + kw.len()..].trim_start().trim_start_matches(['"', '\'']);
                let tok: String = rest
                    .chars()
                    .take_while(|c| !c.is_whitespace() && *c != ';' && *c != '"' && *c != '\'')
                    .collect();
                let tok = tok.as_str();
                for var in ["$MODDIR/", "$MODPATH/", "${MODDIR}/", "${MODPATH}/"] {
                    if let Some(rel) = tok.strip_prefix(var) {
                        if !rel.is_empty()
                            && !rel.contains("..")
                            && !rel.starts_with('/')
                            && !out.iter().any(|e| e == rel)
                        {
                            out.push(rel.to_string());
                        }
                    }
                }
                from = abs + kw.len();
            }
        }
    }
    out
}

fn my_hookless_writers() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/data/adb/modules") else { return out };
    let mut dirs: Vec<_> = rd.flatten().collect();
    dirs.sort_by_key(|d| d.file_name());
    for d in dirs {
        let mdir = d.path();
        let Some(id) = mdir.file_name().and_then(|n| n.to_str()) else { continue };
        if id == "meta-nomount" || !mdir.is_dir() {
            continue;
        }
        let Ok(files) = std::fs::read_dir(&mdir) else { continue };
        let mut names: Vec<_> = files.flatten().map(|f| f.path()).collect();
        names.sort();
        for p in names {
            if p.extension().and_then(|e| e.to_str()) != Some("sh") {
                continue;
            }
            if std::fs::read_to_string(&p).is_ok_and(|b| b.contains("my_hookless")) {
                let file = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("?")
                    .to_string();
                out.push((id.to_string(), file));
                break;
            }
        }
    }
    out
}

fn marker_returns_when(files: &[String]) -> &'static str {
    if files.iter().any(|f| ENTRY_SCRIPTS.contains(&f.as_str())) {
        "it is written from a boot script, so it returns on the next boot"
    } else {
        "that is not a boot script, so it returns the next time the module runs it \
         (an action button, an update, its WebUI)"
    }
}

fn unserved_reason(markers: &[String], served: bool) -> Option<&'static str> {
    if served || markers.iter().any(|m| m == "disable" || m == "remove") {
        return None;
    }
    if markers.iter().any(|m| m == "skip_mount") {
        Some("skip_mount")
    } else {
        Some("none")
    }
}

fn module_rom_files(mdir: &Path) -> (usize, Vec<String>) {
    let mut n = 0usize;
    let mut parts: Vec<String> = Vec::new();
    let Ok(rd) = std::fs::read_dir(mdir) else { return (0, parts) };
    for e in rd.flatten() {
        let p = e.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else { continue };
        if !crate::pmcache::ROM_PARTITIONS.contains(&name) {
            continue;
        }
        if p.is_symlink() || !p.is_dir() || !Path::new("/").join(name).is_dir() {
            continue;
        }
        let c = count_files(&p, 0);
        if c > 0 {
            n += c;
            parts.push(format!("{name}({c})"));
        }
    }
    (n, parts)
}

fn count_files(dir: &Path, depth: usize) -> usize {
    if depth > 12 {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return 0 };
    let mut n = 0;
    for e in rd.flatten() {
        let p = e.path();
        if p.is_symlink() {
            if !p.is_dir() {
                n += 1;
            }
        } else if p.is_dir() {
            n += count_files(&p, depth + 1);
        } else {
            n += 1;
        }
    }
    n
}

/// The keyword `nomount uid isolated` takes, so a finding can quote a command that
/// works. cli::handlers has its own speller for the same modes, phrased as a sentence
/// fragment for `uid isolated` with no argument.
fn isolated_mode_word(mode: u32) -> &'static str {
    match mode {
        0 => "off",
        1 => "appzygote",
        2 => "platform",
        _ => "both",
    }
}

fn fd_note_applies(kind: crate::nm::LiveKind) -> bool {
    kind == crate::nm::LiveKind::Inject
}

const ENTRY_SCRIPTS: [&str; 5] = [
    "post-fs-data.sh", "service.sh", "boot-completed.sh", "post-mount.sh", "customize.sh",
];

fn reached_only_if_sourced(script: &str) -> &'static str {
    if ENTRY_SCRIPTS.contains(&script) {
        return "";
    }
    " NB: the module SOURCES this helper rather than the manager running it, so it may \
     never run. Check the module's config first."
}

fn scan_module_incompat() -> Vec<(String, String, Incompat, String)> {
    const SCRIPTS: [&str; 5] = ENTRY_SCRIPTS;
    let mut out: Vec<(String, String, Incompat, String)> = Vec::new();
    let Ok(dirs) = std::fs::read_dir(crate::mount::MODULES_DIR) else { return out };
    let mut dirs: Vec<_> = dirs.flatten().collect();
    dirs.sort_by_key(|e| e.file_name());

    for d in dirs {
        let mdir = d.path();
        let stood_down =
            mdir.join("disable").exists() || mdir.join("remove").exists();
        if !mdir.is_dir() || stood_down {
            continue;
        }
        let Some(id) = mdir.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
            continue;
        };
        let mut seen: Vec<Incompat> = Vec::new();
        let mut todo: Vec<String> = SCRIPTS.iter().map(|s| (*s).to_string()).collect();
        for script in SCRIPTS {
            if let Ok(body) = std::fs::read_to_string(mdir.join(script)) {
                for rel in sourced_scripts(&body) {
                    if !todo.contains(&rel) && mdir.join(&rel).is_file() {
                        todo.push(rel);
                    }
                }
            }
        }
        for script in &todo {
            let script = script.as_str();
            let Ok(body) = std::fs::read_to_string(mdir.join(script)) else { continue };
            let vars = rom_path_vars(&body);
            for (k, line) in classify_script(&body, &vars) {
                if !seen.contains(&k) {
                    seen.push(k);
                    out.push((id.clone(), script.to_string(), k, line));
                }
            }
            if !seen.contains(&Incompat::SelfMount) {
                if let Some(evidence) = unresolved_rom_self_mount(&body, &vars) {
                    seen.push(Incompat::SelfMount);
                    out.push((id.clone(), script.to_string(), Incompat::SelfMount, evidence));
                }
            }
        }

        if !seen.contains(&Incompat::ImageBacked) {
            if let Some(img) = find_shipped_image(&mdir, &mdir, 0) {
                out.push((id.clone(), "shipped file".to_string(), Incompat::ImageBacked, img));
            }
        }
    }
    out
}

fn find_shipped_image(
    root: &std::path::Path,
    dir: &std::path::Path,
    depth: u32,
) -> Option<String> {
    const IMG_EXT: [&str; 6] = [".img", ".img.xz", ".img.gz", ".rootfs", ".ext4", ".erofs"];
    if depth > 2 {
        return None;
    }
    let entries = std::fs::read_dir(dir).ok()?;
    let mut dirs = Vec::new();
    for e in entries.flatten() {
        let ft = match e.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        if ft.is_dir() {
            dirs.push(e.path());
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let name = e.file_name();
        let name = name.to_string_lossy().to_lowercase();
        if IMG_EXT.iter().any(|x| name.ends_with(x)) {
            let p = e.path();
            return Some(p.strip_prefix(root).unwrap_or(&p).to_string_lossy().into_owned());
        }
    }
    for d in dirs {
        if let Some(found) = find_shipped_image(root, &d, depth + 1) {
            return Some(found);
        }
    }
    None
}

fn subject_of(f: &Finding) -> Option<&str> {
    fn trim(t: &str) -> &str {
        t.trim_end_matches([',', ':', '.'])
    }
    fn numeric(t: &str) -> bool {
        !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit())
    }
    // A changing sample of paths: naming one would change the row's id from run to run.
    if f.check.starts_with("ghost cloak") || f.check == STILL_LISTED {
        return None;
    }
    let head = trim(f.detail.split([' ', ':']).next().unwrap_or(""));
    if !head.is_empty() && !numeric(head) && head.len() <= 128 {
        return Some(head);
    }
    f.detail
        .split_whitespace()
        .map(trim)
        .find(|t| t.starts_with('/') && t.len() > 1 && t.len() <= 128)
}


/// Module ids kept as they are, so `my_mod` and `my-mod` never share a row's id. Several are
/// joined with `+`, which none can hold: `a-b, c` and `a, b-c` are not the same modules.
fn id_part(owner: &str) -> String {
    let kept = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    let one = |m: &str| m.split(|c| !kept(c)).filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-");
    owner.split(", ").map(one).collect::<Vec<_>>().join("+")
}

/// accepted.list names rows by these ids, so they are made of what the row is about, never of
/// a count or of the row's place in the report.
fn to_checks(findings: Vec<Finding>) -> Vec<Check> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    findings
        .into_iter()
        .map(|x| {
            let owner = x.owner.clone();
            let base = match (&owner, subject_of(&x)) {
                (Some(o), _) => format!("{}-{}", slug(x.check), id_part(o)),
                (None, Some(s)) => format!("{}-{}", slug(x.check), slug(s)),
                (None, None) => slug(x.check),
            };
            let n = seen.entry(base.clone()).or_insert(0);
            *n += 1;
            let id = if *n == 1 { base } else { format!("{base}-{n}") };
            let mut c = Check::new(
                Section::Plan,
                id,
                x.check,
                verdict_of(&x.level),
                x.detail.clone(),
            )
            .meaning(x.detail);
            if let Some(o) = owner {
                c = c.owner(first_few(&o.split(", ").map(str::to_string).collect::<Vec<_>>(), 3));
            }
            c
        })
        .collect()
}

/// Up to `max` of them, then how many more.
fn first_few(v: &[String], max: usize) -> String {
    match v.len().saturating_sub(max) {
        0 => v.join(", "),
        more => format!("{} and {more} more", v[..max].join(", ")),
    }
}

/// One row for each set of modules, naming the one that wins. Modules that only hide the same
/// path agree, so they get none.
fn claimed_twice(plan: &[PlanEntry], collisions: Vec<crate::mount::Collision>) -> Vec<Finding> {
    let shipped: HashSet<&Path> =
        plan.iter().filter(|e| e.kind != PlanKind::Whiteout).map(|e| e.target.as_path()).collect();
    let mut sets: BTreeMap<(String, Vec<String>), Vec<String>> = BTreeMap::new();
    for c in collisions {
        let mut losers = c.losers;
        losers.retain(|l| *l != c.winner);
        losers.sort();
        losers.dedup();
        if !losers.is_empty() && shipped.contains(c.target.as_path()) {
            sets.entry((c.winner, losers)).or_default().push(c.target.display().to_string());
        }
    }
    sets.into_iter()
        .map(|((winner, losers), mut at)| {
            at.sort();
            Finding {
                owner: Some(format!("{winner}, {}", losers.join(", "))),
                level: Level::Warn,
                check: "target claimed twice",
                detail: format!(
                    "{winner} and {} change the same {} file(s). The version from {winner} is \
                     used: {}",
                    losers.join(", "),
                    at.len(),
                    first_few(&at, 3)
                ),
            }
        })
        .collect()
}

const NOT_LIVE: &str = "planned rule not live";
const NOT_ABSORBED: &str = "module mount not absorbed";
const LEFT: &str = "module mount left by design";
const CANNOT_TAKE: &str = "foreign mount absorb cannot take";
const ELSEWHERE: &str = "foreign mount in another namespace";

/// The module a mount's files come from.
fn mount_owner(source: &Path) -> Option<String> {
    crate::absorb::module_dir_of(source)?.file_name().map(|n| n.to_string_lossy().into_owned())
}

/// Which row a mount belongs to and why it is still there.
fn mount_reason(
    s: &crate::absorb::Surveyed,
    takeover_off: bool,
) -> (Level, &'static str, String) {
    use crate::absorb::{Declined, Disposition, APP_MOUNT_LEFT};
    let my = |p: &Path| crate::absorb::on_my_partition(p);
    let not_absorbed = |why: String| (Level::Warn, NOT_ABSORBED, why);
    match &s.disposition {
        Disposition::Declined(d) => (
            Level::Info,
            LEFT,
            match d {
                Declined::Framework(_) => "a hook framework, and without its mounts Zygisk and Xposed \
                                           stop working"
                    .to_string(),
                Declined::Listed(crate::absorb::BUILTIN_LIST) => {
                    "a known hook path, which NoMount leaves alone".to_string()
                }
                Declined::Listed(from) => {
                    format!("listed in {from}. Remove the entry to take it over")
                }
                Declined::HooksElsewhere(_) => "the module also mounts a known hook path, so all its \
                                                mounts are left alone"
                    .to_string(),
                Declined::MustBind => "a my_* path needs a real mount, since serving it any other way can \
                                       stop the phone from starting"
                    .to_string(),
            },
        ),
        Disposition::Leaking(APP_MOUNT_LEFT) => (Level::Info, LEFT, APP_MOUNT_LEFT.to_string()),
        _ if takeover_off && s.source.starts_with("/data/adb") => (
            Level::Info,
            LEFT,
            "taking over other modules' mounts is off. `nomount module takeover on` turns it back on"
                .to_string(),
        ),
        Disposition::Leaking(why) => (Level::Warn, CANNOT_TAKE, why.to_string()),
        Disposition::Redundant if my(&s.target) => not_absorbed(
            "NoMount already serves the same files, but a my_* path cannot change while Android \
             runs. Remove the mount from the module's scripts"
                .to_string(),
        ),
        Disposition::Redundant => not_absorbed(
            "NoMount already serves the same files, so taking over only removes the mount. The \
             module makes it again at every boot"
                .to_string(),
        ),
        Disposition::Shadowed(w) if my(&s.target) || my(&w.at) => not_absorbed(format!(
            "{} ships the same file, and a my_* path cannot change while Android runs. Remove \
             the mount from one of the two modules",
            w.by
        )),
        Disposition::Shadowed(w) => not_absorbed(format!(
            "{} ships the same file, so taking over removes the mount and the file from {} is \
             served",
            w.by, w.by
        )),
        Disposition::Absorb if my(&s.target) => not_absorbed(
            "a my_* path cannot change while Android runs, so it is taken over at the next boot"
                .to_string(),
        ),
        Disposition::Absorb if crate::absorb::is_hiding_bind(&s.source) => not_absorbed(
            "an empty folder, mounted to hide what the ROM has there. Taking over hides it without \
             a mount"
                .to_string(),
        ),
        Disposition::Absorb if s.source.is_dir() => not_absorbed(
            "a mounted folder. Only `nomount absorb --include-dirs` takes it over, and files the \
             module adds later are then missed"
                .to_string(),
        ),
        Disposition::Absorb => not_absorbed(
            "can be taken over. That also runs at boot, so boot.log may say why it did not work"
                .to_string(),
        ),
    }
}

/// Whether a plain `nomount absorb` on a running system takes this mount. `droppable` is
/// absorb's own test of the target.
fn taken_by_absorb(s: &crate::absorb::Surveyed, droppable: impl Fn(&Path) -> bool) -> bool {
    use crate::absorb::{is_hiding_bind, on_my_partition, Disposition};
    match &s.disposition {
        _ if on_my_partition(&s.target) => false,
        Disposition::Absorb => !s.source.is_dir() || is_hiding_bind(&s.source),
        Disposition::Shadowed(w) => !on_my_partition(&w.at),
        Disposition::Redundant => droppable(&s.target),
        _ => false,
    }
}

/// One row for each module and kind, with every reason and a few of the paths.
fn mount_findings(
    surveyed: &[crate::absorb::Surveyed],
    takeover_off: bool,
) -> Vec<Finding> {
    type Whys = BTreeMap<String, Vec<String>>;
    let mut rows: BTreeMap<(&str, Option<String>), (Level, Whys)> = BTreeMap::new();
    for s in surveyed {
        let (level, check, why) = mount_reason(s, takeover_off);
        let owner = mount_owner(&s.source);
        let at = match owner {
            Some(_) => s.target.display().to_string(),
            None => format!("{} <- {}", s.target.display(), s.source.display()),
        };
        let row = rows.entry((check, owner)).or_insert_with(|| (level, BTreeMap::new()));
        row.1.entry(why).or_default().push(at);
    }
    rows.into_iter()
        .map(|((check, owner), (level, whys))| {
            let n: usize = whys.values().map(Vec::len).sum();
            let (mounts, them) = if n == 1 { ("mount", "it") } else { ("mounts", "them") };
            let who = owner.as_deref().unwrap_or("Something outside your modules");
            let lead = match check {
                LEFT => format!("{who} keeps {n} {mounts} on purpose. Apps can see {them}."),
                CANNOT_TAKE => format!(
                    "{who} keeps {n} {mounts} NoMount cannot take over. Apps can see {them}.{}",
                    if owner.is_some() { " Turn the module off if that matters." } else { "" }
                ),
                _ => format!("{who} still has {n} real {mounts}, and apps can see {them}."),
            };
            let whys: Vec<String> = whys
                .into_iter()
                .map(|(why, mut at)| {
                    at.sort();
                    format!("{}: {why}.", first_few(&at, 3))
                })
                .collect();
            Finding { level, check, detail: format!("{lead} {}", whys.join(" ")), owner }
        })
        .collect()
}

/// Mounts only another namespace has, one row for each module.
fn elsewhere_findings(
    elsewhere: &[crate::absorb::Elsewhere],
    takeover_off: bool,
) -> Vec<Finding> {
    use crate::absorb::{Disposition, APP_MOUNT_LEFT};
    const OFF: &str = "taking over other modules' mounts is off";
    type Lists = [Vec<String>; 2];
    // Keyed by why it is left alone, None when it is not.
    let mut rows: BTreeMap<(Option<&str>, Option<String>), Lists> = BTreeMap::new();
    for e in elsewhere {
        let m = &e.mount;
        let left = match m.disposition {
            Disposition::Leaking(APP_MOUNT_LEFT) => Some(APP_MOUNT_LEFT),
            _ if takeover_off && m.source.starts_with("/data/adb") => Some(OFF),
            _ => None,
        };
        let [at, seen] = rows.entry((left, mount_owner(&m.source))).or_default();
        at.push(format!("{} (from {})", m.target.display(), m.source.display()));
        if !seen.contains(&e.seen_in) {
            seen.push(e.seen_in.clone());
        }
    }
    rows.into_iter()
        .map(|((left, owner), [mut at, seen])| {
            at.sort();
            let why = left.unwrap_or("NoMount cannot take over what it cannot see");
            Finding {
                level: if left.is_some() { Level::Info } else { Level::Warn },
                check: ELSEWHERE,
                detail: format!(
                    "{} put {} mount(s) into {} but not here, and apps can see them. {}: {why}.",
                    owner.as_deref().unwrap_or("Something outside your modules"),
                    at.len(),
                    seen.join(", "),
                    first_few(&at, 3)
                ),
                owner,
            }
        })
        .collect()
}

const STILL_LISTED: &str = "hidden name still listed in its folder";
const UNAPPLIED: &str = "hidden apps not applied";

/// Installed apps on the saved hide list that the engine is not hiding. `appids_of`: None when
/// the lookup failed, empty for an app that is not installed or a pattern with no match.
fn unapplied_hides(
    saved: &[String],
    live: Option<&[u32]>,
    appids_of: impl Fn(&str) -> Option<Vec<u32>>,
) -> Option<Finding> {
    let row = |level, detail| Some(Finding { owner: None, level, check: UNAPPLIED, detail });
    let Some(live) = live else {
        return row(
            Level::Unmeasured,
            "the engine would not list the apps it hides, so your hide list was not compared \
             with it."
                .into(),
        );
    };
    let ids: Vec<Option<Vec<u32>>> = saved.iter().map(|a| appids_of(a)).collect();
    let missing = ids
        .iter()
        .flatten()
        .flatten()
        .filter(|id| !live.iter().any(|u| crate::blocklist::appid(*u) == **id))
        .collect::<HashSet<_>>()
        .len();
    if missing > 0 {
        return row(
            Level::Warn,
            format!(
                "{missing} app(s) on your hide list are not hidden by the engine, so they see the \
                 modules' files. Run `nomount uid apply`; boot.log says why the last one did not \
                 take."
            ),
        );
    }
    let unread = ids.iter().filter(|i| i.is_none()).count();
    if unread > 0 {
        return row(
            Level::Unmeasured,
            format!("{unread} app(s) on your hide list could not be looked up."),
        );
    }
    None
}

/// What every app is forked from, or a copy of it.
const ZYGOTE_NAMES: &[&str] = &["zygote", "zygote64", "zygote_next", "usap32", "usap64"];

/// Every file a zygote has mapped. None when no zygote's map could be read.
fn zygote_mapped_paths() -> Option<HashSet<PathBuf>> {
    let mut out = HashSet::new();
    let mut read = false;
    for e in fs::read_dir("/proc").ok()?.filter_map(Result::ok) {
        let pid = e.file_name().to_string_lossy().into_owned();
        if !pid.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(format!("/proc/{pid}/cmdline")) else { continue };
        if !ZYGOTE_NAMES.contains(&raw.split('\0').next().unwrap_or("").trim()) {
            continue;
        }
        let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) else { continue };
        read = true;
        out.extend(
            maps.lines()
                .filter_map(|l| crate::audit::maps_pathname(l.strip_suffix(" (deleted)").unwrap_or(l)))
                .filter(|p| p.starts_with('/'))
                .map(PathBuf::from),
        );
    }
    read.then_some(out)
}

/// Served files zygote maps that a hidden app is not served by path. Zygote is uid 0, so a
/// rule that does not serve root left zygote the stock file.
fn zygote_inherited(live: &[LiveRule], mapped: &HashSet<PathBuf>) -> Vec<PathBuf> {
    live.iter()
        .filter(|r| {
            r.kind == crate::nm::LiveKind::Inject && !r.public && r.serves(0) && mapped.contains(&r.target)
        })
        .map(|r| r.target.clone())
        .collect()
}

const UNSERVED: &str = "module content not served";
const ZYGOTE_MAPPED: &str = "zygote maps a rule hidden apps are not served";

/// The doctor's own advice on a row, as commands the WebUI offers. `visible` are the added
/// files zygote maps; `marked` the modules a skip_mount marker leaves unserved; `takeable`
/// whose mounts a plain `nomount absorb` takes.
fn attach_fixes(
    checks: &mut [Check],
    visible: &[PathBuf],
    marked: &[String],
    takeable: &[Option<String>],
) {
    let s = |v: &str| v.to_string();
    for c in checks {
        if c.name == ZYGOTE_MAPPED && !visible.is_empty() {
            let mut args = vec![s("public"), s("add")];
            args.extend(visible.iter().filter_map(|p| p.to_str()).map(s));
            c.fixes.push(Fix {
                label: "Keep them visible",
                confirm: format!(
                    "Hidden apps will see the {} added file(s) zygote already maps, so their maps \
                     and their own reads agree. Apps already running keep their view until they \
                     restart.",
                    args.len() - 2
                ),
                args,
                reload: true,
            });
        } else if c.name == UNAPPLIED && c.verdict == Verdict::Warn {
            c.fixes.push(Fix {
                label: "Hide them now",
                args: vec![s("uid"), s("apply")],
                confirm: String::new(),
                reload: false,
            });
        } else if c.name == NOT_LIVE {
            c.fixes.push(Fix {
                label: "Reload",
                args: vec![s("reload")],
                confirm: String::new(),
                reload: false,
            });
        } else if c.name == NOT_ABSORBED && takeable.contains(&c.owner) {
            c.fixes.push(Fix {
                label: "Take over",
                args: vec![s("absorb")],
                confirm: "NoMount serves these files itself and removes the mounts, for every \
                          module where it can. An open app keeps what it saw until it restarts."
                    .into(),
                reload: false,
            });
        } else if c.name == UNSERVED && c.owner.as_ref().is_some_and(|o| marked.contains(o)) {
            let id = c.owner.clone().unwrap_or_default();
            c.fixes.push(Fix {
                label: "Serve it",
                confirm: format!(
                    "Deletes /data/adb/modules/{id}/skip_mount and reloads, so its files are \
                     served. If the module's own bootloop guard wrote that marker, the problem \
                     it stopped can come back."
                ),
                args: vec![s("module"), s("serve"), id.clone()],
                reload: true,
            });
            c.fixes.push(Fix {
                label: "Leave it off",
                confirm: String::new(),
                args: vec![s("module"), s("skip"), id],
                reload: false,
            });
        }
    }
}

pub fn plan_checks() -> Result<(Vec<Check>, Vec<crate::check::Fact>)> {
    let mut f: Vec<Finding> = Vec::new();
    let mut visible: Vec<PathBuf> = Vec::new();
    let mut marked: Vec<String> = Vec::new();
    let (plan, skipped, refused) = collect_plan()?;

    let mut holes: HashMap<&str, Vec<&Path>> = HashMap::new();
    let mut no_partition: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for e in &plan {
        if e.kind == PlanKind::Whiteout && crate::mount::whiteout_leaves_hole(&e.target) {
            holes.entry(e.module.as_str()).or_default().push(e.target.as_path());
        }

        if e.kind == PlanKind::Inject && !e.source.exists() {
            let detail = match fs::symlink_metadata(&e.source) {
                Ok(m) if m.file_type().is_symlink() => {
                    let dest = fs::read_link(&e.source)
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|err| format!("(unreadable link: {err})"));
                    format!(
                        "{} -> {} is a symlink to {dest}, which does not exist. Injection \
                         serves a link's target, so this produces no rule and the path \
                         never appears: an installer that symlinks before its target \
                         lands hits this",
                        e.target.display(),
                        e.source.display(),
                    )
                }
                _ => format!("{} -> {} (source missing)", e.target.display(), e.source.display()),
            };
            f.push(Finding { level: Level::Error, check: "missing backing", detail, owner: None });
        }

        if let Some(part) = partition_of(&e.target) {
            if !Path::new(&format!("/{part}")).is_dir() {
                no_partition.entry(e.module.as_str()).or_default().insert(format!("/{part}"));
            }
        }
    }
    f.extend(no_partition.into_iter().map(|(module, parts)| Finding {
        owner: Some(module.to_string()),
        level: Level::Warn,
        check: "no such partition",
        detail: format!(
            "{module} has files for {}, which this phone does not have",
            parts.into_iter().collect::<Vec<_>>().join(", ")
        ),
    }));

    {
        let served_under: std::collections::HashSet<(&str, &Path)> = plan
            .iter()
            .flat_map(|e| {
                let m = e.module.as_str();
                e.target.ancestors().map(move |a| (m, a))
            })
            .collect();
        let mut by_module: HashMap<&str, Vec<&crate::mount::Refused>> = HashMap::new();
        for r in &refused {
            // Only the convergence-symlink reason is explained by the module serving
            // something at or below the path. Keyed on the ancestor closure alone this
            // also swallowed the .replace-at-a-partition-root and inject-would-mask-dir
            // refusals, which nothing else reports - the verdict then read clean while
            // the module's content was unserved.
            if r.why.starts_with("it is a symlink to a directory")
                && served_under.contains(&(r.module.as_str(), r.target.as_path()))
            {
                continue;
            }
            by_module.entry(r.module.as_str()).or_default().push(r);
        }
        let mut mods: Vec<&&str> = by_module.keys().collect();
        mods.sort_unstable();
        for m in mods {
            let rs = &by_module[*m];
            let shown: Vec<String> = rs
                .iter()
                .take(3)
                .map(|r| format!("{} ({})", r.target.display(), r.why))
                .collect();
            let more = rs.len().saturating_sub(shown.len());
            f.push(Finding {
                owner: Some(m.to_string()),
                level: Level::Warn,
                check: "module entry refused",
                detail: format!(
                    "{m}: {} entr(ies) the planner refused, so that content is not served and \
                     nothing else reports it. {}{}",
                    rs.len(),
                    shown.join(", "),
                    if more > 0 { format!(", and {more} more") } else { String::new() }
                ),
            });
        }
    }

    let mut nested: Vec<(&Path, &str)> = Vec::new();
    for e in &plan {
        let mut segs = e.target.components().skip(1).filter_map(|c| c.as_os_str().to_str());
        if let (Some(a), Some(b)) = (segs.next(), segs.next()) {
            if a == b {
                nested.push((e.target.as_path(), e.module.as_str()));
            }
        }
    }
    nested.sort_by_key(|(t, _)| *t);
    for (target, module) in &nested {
        f.push(Finding {
            owner: None,
            level: Level::Error,
            check: "partition name nested",
            detail: format!(
                "{} <- {module}: the path repeats a partition name, so this is serving \
                 content at a directory the ROM does not have. It happens when a module \
                 ships both `product/` and `system/product/` and the installer nests one \
                 inside the other -- ship only one of the two.",
                target.display()
            ),
        });
    }

    let served: Vec<&Path> = plan
        .iter()
        .filter(|e| e.kind != PlanKind::Whiteout)
        .map(|e| e.target.as_path())
        .collect();

    let ours_set: std::collections::HashSet<&Path> = served
        .iter()
        .flat_map(|t| t.ancestors())
        .collect();

    let ours = |p: &Path| ours_set.contains(p);

    let is_apk_container = |p: &Path| {
        p.ancestors().any(|a| {
            a.parent().and_then(|g| g.file_name()).is_some_and(|n| {
                matches!(n.to_str(), Some("app" | "priv-app" | "overlay" | "framework"))
            })
        })
    };

    let mut by_parent: HashMap<&Path, (Vec<String>, usize)> = HashMap::new();
    for e in &plan {
        if e.kind == PlanKind::Whiteout {
            continue;
        }
        let Some(parent) = e.target.parent() else { continue };
        if is_partition_root(parent) || parent.parent().is_none() || is_apk_container(parent) {
            continue;
        }
        let slot = by_parent.entry(parent).or_insert((Vec::new(), 0));
        slot.0.push(e.module.clone());
        slot.1 += 1;
    }

    let mut invented: HashMap<PathBuf, (Vec<String>, usize)> = HashMap::new();
    for (parent, slot) in by_parent {
        let has_stock = match fs::read_dir(parent) {
            Ok(rd) => rd.flatten().any(|d| !ours(&parent.join(d.file_name()))),
            Err(_) => false,
        };
        if has_stock {
            continue;
        }
        invented.insert(parent.to_path_buf(), slot);
    }

    invented.retain(|_, (_, n)| *n > 1);

    let invented_dirs: std::collections::HashSet<PathBuf> = invented.keys().cloned().collect();
    let mut rolled: Vec<(PathBuf, Vec<String>, usize)> = invented
        .into_iter()
        .filter(|(p, _)| !p.ancestors().skip(1).any(|a| invented_dirs.contains(a)))
        .map(|(p, (mods, n))| {
            let total = served.iter().filter(|t| t.starts_with(&p)).count();
            let mut m = mods;
            m.sort_unstable();
            m.dedup();
            (p, m, total.max(n))
        })
        .collect();
    rolled.sort_by(|a, b| a.0.cmp(&b.0));

    if !rolled.is_empty() {
        let mut by_mod: HashMap<String, Vec<(&Path, usize)>> = HashMap::new();
        for (p, m, n) in &rolled {
            let parent = p.parent().unwrap_or(Path::new("/")).display();
            by_mod
                .entry(format!("{} under {}", m.join(", "), parent))
                .or_default()
                .push((p.as_path(), *n));
        }
        let mut groups: Vec<(String, Vec<(&Path, usize)>)> = by_mod.into_iter().collect();
        groups.sort_by(|a, b| a.0.cmp(&b.0));

        let list = groups
            .iter()
            .map(|(mods, dirs)| {
                let files: usize = dirs.iter().map(|(_, n)| n).sum();
                if dirs.len() <= 3 {
                    let names = dirs
                        .iter()
                        .map(|(p, n)| format!("{} ({n} file(s))", p.display()))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("{mods}: {names}")
                } else {
                    format!("{mods}: {} directories ({files} file(s) total)", dirs.len())
                }
            })
            .collect::<Vec<_>>()
            .join("; ");
        f.push(Finding {
            owner: None,
            level: Level::Info,
            check: "directory holds only injected files",
            detail: format!(
                "{list}. Injected files normally take their inode numbers from the gaps \
                 between the stock files sitting beside them, which is what makes them \
                 blend in -- but that needs stock files in the same directory to borrow \
                 gaps from. A directory holding only injected files has none, so its \
                 inodes come from above the partition's high-water mark instead and form \
                 one contiguous run. Ship into a directory that already has stock content \
                 and it disappears."
            ),
        });
    }

    if Path::new(crate::mount::MY_HOOKLESS_MARKER).exists() {
        let writers = my_hookless_writers();
        f.push(Finding {
            owner: None,
            level: Level::Info,
            check: "my_* served by injection",
            detail: if writers.is_empty() {
                format!(
                    "my_* is served by injection, so it adds no mounts. No module's entry \
                     script writes the marker, so it is probably your own opt-in. Remove {} \
                     for binds.",
                    crate::mount::MY_HOOKLESS_MARKER
                )
            } else {
                format!(
                    "my_* is served by injection, so it adds no mounts. {} wrote the marker, \
                     not the Suite. Remove {} for binds; {}.",
                    writers
                        .iter()
                        .map(|(id, file)| format!("{id} ({file})"))
                        .collect::<Vec<_>>()
                        .join(", "),
                    crate::mount::MY_HOOKLESS_MARKER,
                    marker_returns_when(
                        &writers.iter().map(|(_, f)| f.clone()).collect::<Vec<_>>()
                    )
                )
            },
        });
    }

    let served_modules: std::collections::HashSet<&str> =
        plan.iter().map(|e| e.module.as_str()).collect();
    let blocklisted = crate::mount::load_blocklist();
    if let Ok(rd) = std::fs::read_dir("/data/adb/modules") {
        let mut dirs: Vec<_> = rd.flatten().collect();
        dirs.sort_by_key(|d| d.file_name());
        for d in dirs {
            let mdir = d.path();
            let Some(id) = mdir.file_name().and_then(|n| n.to_str()) else { continue };
            if id == "meta-nomount" || !mdir.is_dir() || blocklisted.contains(id) {
                continue;
            }
            let markers: Vec<String> = ["disable", "remove", "skip_mount"]
                .iter()
                .filter(|m| mdir.join(m).exists())
                .map(|m| (*m).to_string())
                .collect();
            let Some(why) = unserved_reason(&markers, served_modules.contains(id)) else {
                continue;
            };
            let (n, parts) = module_rom_files(&mdir);
            if n == 0 {
                continue;
            }
            if why == "skip_mount" {
                marked.push(id.to_string());
            }
            f.push(Finding {
                owner: Some(id.to_string()),
                level: Level::Warn,
                check: UNSERVED,
                detail: if why == "skip_mount" {
                    format!(
                        "{id} ships {n} file(s) under {} and is served by nothing: it carries a \
                         `skip_mount` marker, so the Suite leaves its tree alone. If you did not \
                         put that marker there, something else did -- a module's own bootloop \
                         guard writes one and never clears it, and the module then stays enabled \
                         and inert indefinitely. Delete /data/adb/modules/{id}/skip_mount to serve \
                         it, unless the module mounts its own content on purpose.",
                        parts.join(" ")
                    )
                } else {
                    format!(
                        "{id} ships {n} file(s) under {} and is served by nothing, with no \
                         disable/remove/skip_mount marker to explain it. That is the Suite's \
                         problem, not the module's: run `nomount plan` for the per-file refusal \
                         reasons.",
                        parts.join(" ")
                    )
                },
            });
        }
    }

    for (module, script, kind, hit) in scan_module_incompat() {
        f.push(Finding {
            owner: Some(module.clone()),
            level: kind.level(),
            check: kind.check(),
            detail: format!(
                "{module} ({script}): `{hit}`. {}{}",
                kind.explain(),
                reached_only_if_sourced(&script)
            ),
        });
    }

    f.extend(claimed_twice(&plan, crate::mount::served_plan(plan.clone()).1));

    if let (Ok(raw), Ok(hide)) = (
        std::fs::read_to_string("/data/adb/nomount/blocklist"),
        crate::blocklist::read_for_report(),
    ) {
        let hidden: std::collections::HashSet<String> = hide.into_iter().collect();
        let stale: Vec<String> = raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter(|l| !Path::new("/data/adb/modules").join(l).is_dir())
            .filter(|l| hidden.contains(*l))
            .map(str::to_string)
            .collect();
        if !stale.is_empty() {
            // Never spell the package names here. `check` does not set
            // NM_REDACT_HIDE_LIST, so this text reaches audit.json and the WebUI's raw
            // report verbatim, and redactUids is uid-shaped - it cannot catch a package
            // name. The count is the actionable part; the file is named so you can read
            // it yourself.
            f.push(Finding {
                owner: None,
                level: Level::Info,
                check: "stale legacy blocklist entries",
                detail: format!(
                    "{} entry/entries in /data/adb/nomount/blocklist are hidden apps. They moved \
                 to `uidhide` and do nothing here; remove them.",
                    stale.len()
                ),
            });
        }
    }

    let kernel_umount = crate::manager::kernel_umount_enabled();
    if kernel_umount == Some(true) {
        f.push(Finding {
            owner: None,
            level: Level::Info,
            check: "manager kernel umount ON",
            detail: match crate::bind::tracked_result() {
                Ok(v) if v.is_empty() => "\"Kernel umount\" is ON but nothing here is a mount, \
                     so it has nothing to unmount. Hide per app with `nomount uid block <pkg>`."
                    .to_string(),
                Ok(v) => {
                    let binds = v.len();
                    format!(
                        "\"Kernel umount\" is ON and this device has {binds} bind mount(s) of \
                         ours. It does hide those from an app's mount table; it cannot touch \
                         the injections, which are not mounts."
                    )
                }
                Err(e) => format!(
                    "\"Kernel umount\" is ON; whether we have any bind mounts could not be read \
                     ({}: {e}). Either way it cannot touch the injections.",
                    crate::bind::BINDS_LIST
                ),
            },
        });
    }

    if kernel_umount.is_none() && crate::manager::ksu_manager_present() {
        f.push(Finding {
            owner: None,
            level: Level::Info,
            check: "manager kernel umount unknown",
            detail: match crate::bind::tracked_result() {
                Ok(v) if v.is_empty() => "\"Kernel umount\" could not be read, so it is UNKNOWN \
                     rather than off. Nothing here is a mount, so it has nothing to unmount \
                     either way."
                    .to_string(),
                Ok(v) => {
                    let binds = v.len();
                    format!(
                        "\"Kernel umount\" could not be read, so it is UNKNOWN rather than off, \
                         and this device has {binds} bind mount(s) of ours. It is the only thing \
                         that hides those from an app's mount table; worth checking."
                    )
                }
                Err(e) => format!(
                    "\"Kernel umount\" could not be read, and neither could our bind record ({}: \
                     {e}). The injections are unaffected either way.",
                    crate::bind::BINDS_LIST
                ),
            },
        });
    }

    let nm = Nm::new();
    let engine = nm.version().ok();
    let live_ok = engine.is_some();

    let follow_ksu_set = crate::blocklist::follow_ksu_denylist();
    if follow_ksu_set.is_none() {
        f.push(Finding {
            owner: None,
            level: Level::Warn,
            check: "per-UID settings unreadable",
            detail: "uidhide.conf exists and could not be read, so whether the hide list \
                 follows KernelSU's DenyList is unknown. `nomount uid apply` treats that as \
                 unknown and un-hides nothing, but it also cannot apply the DenyList, so \
                 newly installed apps it covers are not picked up. Check the file's mode \
                 and SELinux label - it should be 0600 root:root, u:object_r:adb_data_file."
                .to_string(),
        });
    }
    let follow_ksu = follow_ksu_set.unwrap_or(false);
    let ksu_default = crate::ksu::global_umount_default();
    if follow_ksu && !crate::ksu::available() {
        f.push(Finding {
            owner: None,
            level: Level::Warn,
            check: "KernelSU DenyList followed but unreadable",
            detail: "set to follow KernelSU's DenyList, but no driver answered, so it is \
                 treated as unread: nothing is hidden or un-hidden by it. `nomount uid ksu off` \
                 if this kernel has no KernelSU."
                .to_string(),
        });
    } else if follow_ksu && ksu_default == Some(true) {
        f.push(Finding {
            owner: None,
            level: Level::Warn,
            check: "KernelSU umount-by-default ON while followed",
            detail: "following the DenyList while KernelSU's global \"umount modules by \
                 default\" is ON means hiding from every app without its own profile; your \
                 modules reach none of them. Turn that switch off, or `nomount uid ksu off`."
                .to_string(),
        });
    } else if !follow_ksu && crate::ksu::available() {
        let covered = crate::blocklist::installed_packages()
            .and_then(|i| crate::blocklist::ksu_denylist(&i))
            .map(|h| h.len());
        if covered.unwrap_or(0) > 0 || ksu_default == Some(true) {
            f.push(Finding {
                owner: None,
                level: Level::Info,
                check: "KernelSU DenyList not followed",
                detail: format!(
                    "KernelSU's DenyList covers {} app(s){}; the Suite ignores it, \
                     injections are not mounts. `nomount uid ksu on` follows it.",
                    covered
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "an unknown number of".into()),
                    if ksu_default == Some(true) {
                        " (global umount-by-default is ON, so every app without its own \
                         profile)"
                    } else {
                        ""
                    }
                ),
            });
        }
    }

    let mut hide_list_unreadable = false;
    let hidden_apps = match crate::blocklist::read_for_report() {
        Ok(v) => v,
        Err(e) => {
            hide_list_unreadable = true;
            f.push(Finding {
                owner: None,
                level: Level::Unmeasured,
                check: "hide list not readable",
                detail: format!(
                    "the per-app hide list could not be read ({e:#}), so the checks that ask whether a hidden app is served consistently did not run."
                ),
            });
            Vec::new()
        }
    };
    let paused = crate::blocklist::paused();
    if !paused.is_empty() {
        f.push(Finding {
            owner: None,
            level: Level::Info,
            check: "hidden app shown until reboot",
            detail: format!(
                "{} hidden app(s) see the modules' files until the next reboot, as you asked. \
                 `nomount uid resume <pkg>` hides one again now.",
                paused.len()
            ),
        });
    }
    // Parked, no pass applies the list, and the guard row says why.
    if live_ok && !hidden_apps.is_empty() && !crate::mount::guard_tripped() {
        let installed = crate::blocklist::installed_packages();
        let done = nm.uid_list_live().ok().map(|l| [l, paused.clone()].concat());
        f.extend(unapplied_hides(&hidden_apps, done.as_deref(), |a| {
            if crate::blocklist::is_pattern(a) {
                // A pattern never hides below the app range.
                let hits = crate::blocklist::expand(a, installed.as_deref()?).ok()?;
                return Some(
                    hits.into_iter()
                        .map(|(_, u)| crate::blocklist::appid(u))
                        .filter(|u| *u >= crate::blocklist::FIRST_APP_APPID)
                        .collect(),
                );
            }
            match crate::blocklist::resolve(a) {
                Ok(crate::blocklist::Resolved::Uid(u)) => Some(vec![u]),
                Ok(crate::blocklist::Resolved::NotInstalled) => Some(Vec::new()),
                Err(_) => None,
            }
        }));
    }
    let mut pm_rules = 0usize;
    let mut pm_rules_no_public: Vec<PathBuf> = Vec::new();
    if !live_ok {
        f.push(Finding {
            owner: None,
            level: Level::Unmeasured,
            check: "plan cross-checks did not run",
            detail: "the engine did not answer, so the checks that compare the plan against the \
                     live rules were skipped. Everything reported here is the plan alone. Run \
                     `nomount check --device` for the engine's own verdict."
                .to_string(),
        });
    }
    let mut live_injects: Option<usize> = None;
    if live_ok {
        let listed = nm.list();
        if let Err(e) = &listed {
            f.push(Finding {
                owner: None,
                level: Level::Unmeasured,
                check: "plan live-rule checks did not run",
                detail: format!(
                    "the engine answered its version but would not list its rules ({e:#}), so \
                     the checks that compare the plan against the live rules were skipped. The \
                     device section reports the dump failure itself; run `nomount check --device` \
                     if you only ran the plan."
                ),
            });
        }
        if let Ok(list) = listed {
            let (live, unread) = crate::nm::parse_list_counted(&list);
            live_injects = Some(live.iter().filter(|r| r.kind == crate::nm::LiveKind::Inject).count());
            if unread > 0 {
                // Every check below treats a rule missing from `live` as a rule the engine
                // no longer holds. A line the parser cannot read looks exactly the same,
                // so say so rather than letting it read as a rule that went away.
                f.push(Finding {
                    owner: None,
                    level: Level::Unmeasured,
                    check: "live rules partly unreadable",
                    detail: format!(
                        "{unread} line(s) of the engine's listing did not parse, so the \
                         comparisons below may report rules as missing that are in fact \
                         held. Usually this means the engine is newer than this suite."
                    ),
                });
            }
            let durable: Option<HashSet<PathBuf>> = crate::whiteout::read()
                .ok()
                .map(|v| v.into_iter().map(PathBuf::from).collect());
            let absorbed: Option<HashSet<PathBuf>> =
                match (
                    crate::absorb::read_absorbed_targets(),
                    crate::absorb::read_absorbed_tmpfs_targets(),
                ) {
                    (Ok(mut a), Ok(t)) => {
                        a.extend(t);
                        Some(a)
                    }
                    (Err(e), _) | (_, Err(e)) => {
                        f.push(Finding {
                            owner: None,
                            level: Level::Warn,
                            check: "take over record unreadable",
                            detail: format!(
                                "a list of what the Suite took over cannot be read ({e}), so \
                                 taking over module mounts can stay stopped until it can"
                            ),
                        });
                        None
                    }
                };
            // The raw plan keeps the losers, for "target claimed twice". Parked, nothing is
            // served and the guard row says so.
            let (served, _) = crate::mount::served_plan(plan.clone());
            let served = crate::mount::keep_taken(served, &crate::absorb::live_injections(&list));
            f.extend(reconcile_plan_and_live(
                if crate::mount::guard_tripped() { &[] } else { &served },
                &live,
                durable.as_ref(),
                absorbed.as_ref(),
                &crate::mount::boot_deferred_tried(),
            ));
            for r in &live {
                let target = &r.target;
                if r.kind == crate::nm::LiveKind::Inject
                    && crate::pmcache::is_pm_published(target)
                {
                    pm_rules += 1;
                    if !r.public {
                        pm_rules_no_public.push(target.clone());
                    }
                }
                if is_partition_root(target) {
                    f.push(Finding {
                        owner: None,
                        level: Level::Error,
                        check: "partition-root rule live",
                        detail: match &r.source {
                            Some(s) => format!("{} is redirected wholesale -> {}", target.display(), s.display()),
                            None => format!("{} ({:?}) masks the whole partition", target.display(), r.kind),
                        },
                    });
                }
                if let Some(part) = partition_of(target).filter(|_| fd_note_applies(r.kind)) {
                    if !ZYGOTE_FD_ALLOWLISTED.contains(&part.as_str()) {
                        let is_overlay_apk = target.extension().and_then(|x| x.to_str()) == Some("apk")
                            && target.components().any(|c| c.as_os_str() == "overlay");
                        if is_overlay_apk {
                            f.push(Finding {
                                owner: None,
                                level: Level::Error,
                                check: "not FD-allowlisted",
                                detail: format!(
                                    "{} lives on /{part}: an overlay APK here aborts forkSystemServer",
                                    target.display()
                                ),
                            });
                        }
                    }
                }
            }
            if !hidden_apps.is_empty() {
                let inherited = zygote_mapped_paths()
                    .map(|m| zygote_inherited(&live, &m))
                    .unwrap_or_default();
                if !inherited.is_empty() {
                    // Only an added file can be declared; the engine keeps a replaced one hidden.
                    let mut old_engine = String::new();
                    if let Some(stock) = nm.stock_rules() {
                        let n = inherited
                            .iter()
                            .filter(|t| crate::pmcache::in_zygote_dir(t) && stock.get(*t) == Some(&true))
                            .count();
                        if n > 0 {
                            old_engine = format!(
                                " {n} of them replace stock fonts/ or framework/ files, which \
                                 only engine 1.36.15 or newer keeps visible: this kernel's engine \
                                 is older."
                            );
                        }
                        visible = inherited.iter().filter(|t| stock.get(*t) == Some(&false)).cloned().collect();
                    }
                    let shown: Vec<String> =
                        inherited.iter().take(3).map(|t| t.display().to_string()).collect();
                    let more = inherited.len().saturating_sub(shown.len());
                    f.push(Finding {
                        owner: None,
                        level: Level::Warn,
                        check: ZYGOTE_MAPPED,
                        detail: format!(
                            "zygote has {} served file(s) mapped that your {} hidden app(s) get \
                             stock or not found by path. If zygote loaded them after the rule, \
                             each app inherits the module's mapping and its maps contradict its \
                             own stat and read. List an added file in public.txt; a replaced file \
                             outside fonts/ and framework/ cannot be made public.{old_engine} {}{}",
                            inherited.len(),
                            hidden_apps.len(),
                            shown.join(", "),
                            if more > 0 { format!(", and {more} more") } else { String::new() }
                        ),
                    });
                }
            }
        }
    }

    let engine_v = engine.unwrap_or(0);
    if live_ok
        && !hidden_apps.is_empty()
        && engine_v >= crate::nm::caps::PUBLIC_ON_READ_PATHS
        && !pm_rules_no_public.is_empty()
    {
        let shown: Vec<String> =
            pm_rules_no_public.iter().take(3).map(|t| t.display().to_string()).collect();
        let more = pm_rules_no_public.len().saturating_sub(shown.len());
        f.push(Finding {
            owner: None,
            level: Level::Warn,
            check: "PM-published rule not opted out of hiding",
            detail: format!(
                "engine v{engine_v}: {} rule(s) Android registered are hidden from your {} hidden \
                 app(s), so those apps get \"not found\" for a file Android says exists. Re-run \
                 the mount pass. {}{}",
                pm_rules_no_public.len(),
                hidden_apps.len(),
                shown.join(", "),
                if more > 0 { format!(", and {more} more") } else { String::new() }
            ),
        });
    }

    if live_ok
        && !hidden_apps.is_empty()
        && pm_rules > 0
        && engine_v < crate::nm::caps::PM_REGISTERED_EXEMPT
    {
        f.push(Finding {
            owner: None,
            level: Level::Warn,
            check: "engine predates the hiding opt-out",
            detail: format!(
                "engine v{engine_v} is too old to exempt registered apps from hiding, so your {} \
                 hidden app(s) get \"not found\" for {pm_rules} file(s) Android says exist. That \
                 crashes apps that walk the package list. Update the kernel.",
                hidden_apps.len()
            ),
        });
    }

    if live_ok
        && !hidden_apps.is_empty()
        && pm_rules > 0
        && (crate::nm::caps::PM_REGISTERED_EXEMPT..crate::nm::caps::PUBLIC_ON_READ_PATHS)
            .contains(&engine_v)
    {
        f.push(Finding {
            owner: None,
            level: Level::Warn,
            check: "engine strips the opt-out from a replaced PM-published file",
            detail: format!(
                "engine v{engine_v} serves stock bytes to your {} hidden app(s) for any rule that \
                 REPLACES a ROM file, while Android advertises the module's version for it. \
                 Rebuild the kernel from kbuild@hookless >= {}.",
                hidden_apps.len(),
                crate::nm::caps::PUBLIC_ON_READ_PATHS
            ),
        });
    }

    // Absorb never serves an app's patched APK unscoped, so a list it cannot resolve, or an
    // engine without per-rule scopes, leaves every absorbed APK on the stock file. Until
    // now only a boot.log line said so.
    if std::path::Path::new(crate::blocklist::APKSCOPE_PATH).exists() {
        match crate::blocklist::apk_scope() {
            Err(e) => f.push(Finding {
                owner: None,
                level: Level::Warn,
                check: "apkscope cannot be resolved",
                detail: format!(
                    "{e:#}. Absorbed APKs are not served until it resolves, so the apps they \
                     patch run the stock file."
                ),
            }),
            Ok(deny) if !deny.is_empty() && live_ok && engine_v < crate::nm::caps::UID_SCOPE => {
                f.push(Finding {
                    owner: None,
                    level: Level::Warn,
                    check: "engine too old for apkscope",
                    detail: format!(
                        "engine v{engine_v}: apkscope needs per-rule uid scopes (v{}), so \
                         absorbed APK binds are left mounted. Update the kernel, or empty \
                         apkscope.",
                        crate::nm::caps::UID_SCOPE
                    ),
                })
            }
            Ok(_) => {}
        }
    }

    // An absent cloak used to get no row at all, so a kernel built from hookless/ alone
    // read exactly like one with both cloaks. Say so instead of staying silent.
    if live_ok && engine_v >= crate::nm::caps::GHOST_CONTROL_PLANE {
        if nm.ghost_present() == Some(false) {
            f.push(Finding {
                owner: None,
                level: Level::Info,
                check: "existence cloak not in this kernel",
                detail: "this kernel has no _ghost patches. Injected paths stay hidden from the \
                         apps on the hide list, but what no rule names does not: root files and \
                         sockets, mount records (mountinfo, statmount) and TracerPid."
                    .to_string(),
            });
        }
        if nm.pathhide_present() == Some(false) {
            f.push(Finding {
                owner: None,
                level: Level::Info,
                check: "maps cloak not in this kernel",
                detail: "this kernel has no pathhide patches, so the root stack's own files under \
                         /data/adb stay visible in an app's /proc/<pid>/maps, smaps and pagemap."
                    .to_string(),
            });
        }
    }

    if let (Ok(body), Ok(id)) =
        (fs::read_to_string(LKM_GUARDS), fs::read_to_string("/proc/sys/kernel/random/boot_id"))
    {
        // Live, not planned: absorbed rules inject too.
        let injects = live_injects.unwrap_or_else(|| plan.iter().filter(|e| e.kind == PlanKind::Inject).count());
        f.extend(lkm_guard_findings(&body, &id, injects));
    }

    if live_ok && engine_v >= crate::nm::caps::GHOST_CONTROL_PLANE && nm.ghost_present() != Some(false) {
        let listed = nm.ghost_list();
        if let Err(e) = &listed {
            f.push(Finding {
                owner: None,
                level: Level::Unmeasured,
                check: "ghost cloak could not be read",
                detail: format!(
                    "the engine would not list its hidden paths ({e:#}), so the existence cloak was not tested on this kernel. This is not a pass."
                ),
            });
        }
        if let Ok(txt) = &listed {
            let (gpaths, guids) = parse_ghost_tables(txt);
            if !txt.trim().is_empty()
                && gpaths.is_empty()
                && guids.is_empty()
                && ghost_conceal_rows(txt) == 0
            {
                f.push(Finding {
                    owner: None,
                    level: Level::Unmeasured,
                    check: "ghost cloak list could not be parsed",
                    detail: format!(
                        "the engine answered `nm l g` with {} byte(s), but no line matched the \
                         expected `p /abs/path`, `u <uid>` or `c <uid>` grammar, so the existence cloak was \
                         not tested. The kernel's ghost_get_rule() has probably changed format. \
                         This is not a pass.",
                        txt.trim().len()
                    ),
                });
            }
            // An engine-injected path is absent for a hidden uid with or without the cloak,
            // so sampling only those could never fail. Paths no engine rule covers go first:
            // they are the cloak's own work.
            let engine_targets = (!guids.is_empty() && !gpaths.is_empty())
                .then(|| engine_targets_of(nm.list_retry()));
            let unclassified = matches!(engine_targets, Some(Err(_)));
            if let Some(Err(e)) = &engine_targets {
                f.push(Finding {
                    owner: None,
                    level: Level::Unmeasured,
                    check: "ghost cloak sample could not be classified",
                    detail: format!(
                        "the engine would not list its rules ({e:#}), so the cloak's own paths \
                         could not be told from the ones the engine hides by itself, and the \
                         existence cloak was not tested. This is not a pass."
                    ),
                });
            }
            if let (Some(&uid), Some(Ok(engine_targets))) = (guids.first(), engine_targets) {
                const SAMPLE: usize = 16;
                let mut order: Vec<&PathBuf> =
                    gpaths.iter().filter(|p| !engine_targets.contains(*p)).collect();
                order.extend(gpaths.iter().filter(|p| engine_targets.contains(*p)));
                let mut sample = GhostSample {
                    attempted: order.len().min(SAMPLE),
                    ..GhostSample::default()
                };
                for listed in order.into_iter().take(SAMPLE) {
                    let own = !engine_targets.contains(listed);
                    sample.own_listed += usize::from(own);
                    // A `/dir/` rule hides what is inside, never the directory itself.
                    let dir_rule =
                        std::os::unix::ffi::OsStrExt::as_bytes(listed.as_os_str()).ends_with(b"/");
                    let child;
                    let p = if dir_rule {
                        match first_child(listed) {
                            Some(c) => {
                                child = c;
                                &child
                            }
                            None => {
                                sample.no_control += 1;
                                continue;
                            }
                        }
                    } else {
                        listed
                    };
                    // The control: an entry root cannot see either (a match pattern such as
                    // `/adb/modules/`) is absent for everyone and proves nothing about the cloak.
                    if own {
                        match std::fs::symlink_metadata(p) {
                            Ok(_) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                sample.no_control += 1;
                                continue;
                            }
                            Err(_) => {
                                sample.unknown += 1;
                                continue;
                            }
                        }
                    }
                    match ghost_seen_by(uid, p, never_name_beside(p).as_deref()) {
                        GhostSeen::Visible => sample.visible.push(p.display().to_string()),
                        GhostSeen::XattrLeak => sample.leaked.push(p.display().to_string()),
                        GhostSeen::Unlike(rows) => {
                            sample.unlike.push(format!("{} ({rows})", p.display()))
                        }
                        GhostSeen::Absent => {
                            sample.absent += 1;
                            sample.own_absent += usize::from(own);
                        }
                        GhostSeen::Unknown => sample.unknown += 1,
                    }
                }
                let who = hidden_uid_label(uid, crate::blocklist::redact_hide_list());
                f.extend(ghost_sample_findings(&sample, &who, crate::audit::probe_blocked_reason));
                let listed = crate::ghost::still_listed(
                    gpaths.iter().map(PathBuf::as_path).filter(|p| !engine_targets.contains(*p)),
                    crate::ghost::path_mode,
                );
                if !listed.is_empty() {
                    f.push(Finding {
                        owner: None,
                        level: Level::Warn,
                        check: STILL_LISTED,
                        detail: format!(
                            "{} ghostpaths entr{} in a folder apps can list. The cloak answers \
                             \"does not exist\" for the path, but the name is still in the \
                             folder's listing, and the two disagree: {}",
                            listed.len(),
                            if listed.len() == 1 { "y sits" } else { "ies sit" },
                            listed.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
                        ),
                    });
                }
            } else if !unclassified {
                let nothing_hidden = hidden_apps.is_empty() && !hide_list_unreadable;
                // Live rules count, not just the plan: an injection absorbed from another module
                // or added by hand is served without ever appearing in the plan, and calling that
                // "nothing to inject" reported N/A on a device that had plenty to cloak.
                let nothing_injected =
                    !plan.iter().any(|e| e.kind == PlanKind::Inject) && live_injects == Some(0) && gpaths.is_empty();
                // Replacements and public paths are served stock to a hidden app, not absent:
                // with nothing else injected the cloak has nothing to hide.
                let nothing_to_cloak = !nothing_hidden
                    && !hide_list_unreadable
                    && !nothing_injected
                    && gpaths.is_empty()
                    && crate::ghost::ghostable_count(&nm) == Some(0);
                f.push(Finding {
                    owner: None,
                    // The level has to follow the same reasoning as the text below it. An
                    // unreadable hide list used to print "not a pass, and not a nothing-to-test
                    // either" while being graded NotApplicable - which is not counted as
                    // unmeasured, so the report still claimed to be complete.
                    level: if hide_list_unreadable {
                        Level::Unmeasured
                    } else if nothing_hidden || nothing_injected || nothing_to_cloak {
                        Level::NotApplicable
                    } else {
                        Level::Unmeasured
                    },
                    check: "ghost cloak not populated",
                    detail: if nothing_hidden {
                        "nothing is hidden on this device, so the existence cloak has nothing \
                         to guard: it is only armed for apps on the hide list. Nothing to test."
                            .to_string()
                    } else if hide_list_unreadable {
                        "the hide list could not be read, so whether anything should be cloaked \
                         is unknown: not a pass, and not a \"nothing to test\" either."
                            .to_string()
                    } else if nothing_to_cloak {
                        "every path the Suite serves is a replacement or public, which hidden \
                         apps already get as the stock file, so the existence cloak has nothing \
                         to hide. Nothing to test."
                            .to_string()
                    } else {
                        format!(
                            "the engine returned {} hidden path(s) and {} hidden uid(s); both tables must be \
             non-empty for any guard to fire, so nothing was tested; a kernel built without _ghost \
             answers exactly the same way",
                            gpaths.len(),
                            guids.len()
                        )
                    },
                });
            }
        }
    }

    {
        let hidden_any = !hidden_apps.is_empty();
        let mode = crate::blocklist::hide_isolated();
        if hidden_any {
            // uidhide.conf records what was REQUESTED. `nm k i` only ever wrote the knob, so
            // reporting the config as the posture in force made a boot sync that never ran --
            // or an engine that refused the knob -- read as agreement. Ask what it holds, and
            // only when something is hidden: there is nothing to confirm otherwise.
            let live = nm.knobs_live();
            f.push(match &live {
                Err(e) => Finding {
                    owner: None,
                    level: Level::Unmeasured,
                    check: "isolated-process pools",
                    detail: format!(
                        "uidhide.conf asks for `{}`, and the engine could not be asked what it \
                         actually holds, so the posture in force is unknown: {e}",
                        isolated_mode_word(mode)
                    ),
                },
                Ok((iso, _)) if *iso != mode => Finding {
                    owner: None,
                    level: Level::Warn,
                    check: "isolated-process pools",
                    detail: format!(
                        "uidhide.conf asks for `{}` but the engine holds `{}`, so the setting \
                         never took. `nomount uid isolated {}` pushes it again.",
                        isolated_mode_word(mode),
                        isolated_mode_word(*iso),
                        isolated_mode_word(mode)
                    ),
                },
                Ok(_) => Finding {
                    owner: None,
                    level: if mode == 0 { Level::Warn } else { Level::Info },
                    check: "isolated-process pools",
                    detail: match mode {
                        0 => "Neither isolated pool is hidden, so a hidden app can read through its own isolated child. `nomount uid isolated both` closes that."
                            .to_string(),
                        3 => "Both isolated pools hidden (default). The trade: an unhidden app can tell its own view from its isolated child's. `nomount uid isolated none` takes the other side."
                            .to_string(),
                        m => format!(
                            "hiding covers {} only. Same trade as the default, on one pool.",
                            if m == 1 { "the app-zygote pool" } else { "the platform pool" }
                        ),
                    },
                },
            });
        }
    }

    let injects = plan.iter().filter(|e| e.kind == PlanKind::Inject).count();
    let whiteouts = plan.iter().filter(|e| e.kind == PlanKind::Whiteout).count();
    let binds = plan.iter().filter(|e| e.kind == PlanKind::Bind).count();
    let modules = {
        let mut m: Vec<&str> = plan.iter().map(|e| e.module.as_str()).collect();
        m.sort_unstable();
        m.dedup();
        m.len()
    };

    let surveyed = crate::absorb::survey();
    if let Err(e) = &surveyed {
        f.push(Finding {
            owner: None,
            level: Level::Unmeasured,
            check: "mount survey did not run",
            detail: format!(
                "{e:#}, so NO mount check ran. This is not \"no mounts\": a module mount left standing is visible to any app that reads its own /proc/self/mountinfo."
            ),
        });
    }
    let takeover_off = !crate::absorb::auto_takeover().unwrap_or(true);
    let surveyed = surveyed.unwrap_or_default();
    let aliases = crate::absorb::aliases_here();
    let droppable = |t: &Path| crate::absorb::runtime_droppable(t, &aliases);
    let takeable: Vec<Option<String>> = surveyed
        .iter()
        .filter(|s| mount_reason(s, takeover_off).1 == NOT_ABSORBED && taken_by_absorb(s, droppable))
        .map(|s| mount_owner(&s.source))
        .collect();
    f.extend(mount_findings(&surveyed, takeover_off));

    let elsewhere = match crate::absorb::survey_elsewhere() {
        Ok(v) => v,
        Err(e) => {
            f.push(Finding {
                owner: None,
                level: Level::Unmeasured,
                check: "foreign mount in another namespace",
                detail: format!(
                    "{e:#}. Whether another namespace carries a mount this one cannot see was \
                     not established."
                ),
            });
            Vec::new()
        }
    };
    f.extend(elsewhere_findings(&elsewhere, takeover_off));

    let mut holes: Vec<(&str, Vec<&Path>)> = holes.into_iter().collect();
    holes.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(b.0)));
    for (module, targets) in &holes {
        let shown: Vec<String> = targets.iter().take(3).map(|t| t.display().to_string()).collect();
        let more = targets.len().saturating_sub(shown.len());
        f.push(Finding {
            owner: Some(module.to_string()),
            level: Level::Info,
            check: "whiteout leaves a measurable hole",
            detail: format!(
                "{module}: {} path(s) the engine cannot fully mask: their folder spans several \
                 blocks, so its size still counts the hidden entry. An app that checks the \
                 folder's size can tell something was removed from it. There is nothing to \
                 fix: the module works, and refusing to hide these would break it. {}{}",
                targets.len(),
                shown.join(", "),
                if more > 0 { format!(", and {more} more") } else { String::new() }
            ),
        });
    }

    for (marker, module, count) in expansions_by_marker(&plan) {
        let Some(level) = expansion_level(count) else { continue };
        f.push(Finding {
            owner: Some(module.to_string()),
            level,
            check: "wide replacement expansion",
            detail: format!(
                "{module}: {} expands to {count} hides, one per ROM entry it does not ship. \
                 Correct, but a lot from one marker; narrow it if it was meant to cover less.",
                marker.display()
            ),
        });
    }

    f.sort_by(|a, b| a.level.cmp(&b.level).then(a.check.cmp(b.check)));

    let facts: Vec<crate::check::Fact> = vec![
        ("modules".to_string(), modules.to_string()),
        ("plan_injects".to_string(), injects.to_string()),
        ("plan_whiteouts".to_string(), whiteouts.to_string()),
        ("plan_binds".to_string(), binds.to_string()),
        ("plan_blocklisted".to_string(), skipped.to_string()),
    ];

    let mut checks = to_checks(f);
    attach_fixes(&mut checks, &visible, &marked, &takeable);
    Ok((checks, facts))
}

const LKM_GUARDS: &str = "/data/adb/nomount/lkm-guards";

/// lib.sh writes LKM_GUARDS when the engine module loads: the boot id, then each guard line the
/// kernel logged at warn or above. A clean load leaves only the id; another boot's file is stale.
/// A whole guard off is a warning; a surface one guard cannot reach on this kernel is a note.
/// The maps guard only rewrites injected files' lines, so with nothing injected it is a note too.
fn lkm_guard_findings(body: &str, boot_id: &str, injects: usize) -> Vec<Finding> {
    let mut lines = body.lines();
    let id = boot_id.trim();
    if id.is_empty() || lines.next().map(str::trim) != Some(id) {
        return Vec::new();
    }
    let whole = |l: &str| {
        l.contains(" OFF (") || l.contains("NO guard armed") || l.contains(" guards armed")
            || l.contains(" off: ")
    };
    let (off, partial): (Vec<&str>, Vec<&str>) =
        lines.map(str::trim).filter(|l| !l.is_empty()).partition(|l| whole(l));
    let (listed, partial): (Vec<&str>, Vec<&str>) =
        partial.into_iter().partition(|l| l.contains("staying visible in /proc/modules"));
    let list = |v: &[&str]| {
        let shown: Vec<&str> = v.iter().take(4).copied().collect();
        format!("{}{}", shown.join("; "), if v.len() > shown.len() { "; ..." } else { "" })
    };
    let maps = |l: &str| l.contains("guard maps ") || l.contains("maps spoof off:");
    let maps_only = off.iter().any(|l| maps(l))
        && off.iter().all(|l| maps(l) || l.contains(" guards armed"));
    let mut f = Vec::new();
    if maps_only && injects == 0 {
        f.push(Finding {
            owner: None,
            level: Level::Info,
            check: "engine module maps guard off on this kernel",
            detail: format!(
                "nothing is injected now, so nothing is exposed. Once a module injects files, \
                 an app that maps one sees its real dev:ino in /proc/<pid>/maps: {}",
                list(&off)
            ),
        });
    } else if !off.is_empty() {
        f.push(Finding {
            owner: None,
            level: Level::Warn,
            check: "engine module guards not all armed",
            detail: format!(
                "the engine module loaded, but the kernel reports a guard off, so the surfaces it \
                 closes stay open this boot: {}",
                list(&off)
            ),
        });
    }
    if !partial.is_empty() {
        f.push(Finding {
            owner: None,
            level: Level::Info,
            check: "engine module guards partly reach this kernel",
            detail: format!(
                "{} {} surface(s) are out of reach on this kernel: {}",
                if off.is_empty() { "every guard armed, but" } else { "besides the guard(s) off," },
                partial.len(),
                list(&partial)
            ),
        });
    }
    if !listed.is_empty() {
        f.push(Finding {
            owner: None,
            level: Level::Info,
            check: "engine module listed in /proc/modules",
            detail: format!(
                "the engine module could not take itself off the module list, so root tools see \
                 it there: {}",
                list(&listed)
            ),
        });
    }
    f
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn a_finding_keeps_its_owner_whatever_its_wording() {
        let c = to_checks(vec![Finding {
            level: Level::Warn,
            check: "module content not served",
            detail: "Ships 3 file(s) and is served by nothing".into(),
            owner: Some("mod_a".into()),
        }]);
        assert_eq!(c[0].owner.as_deref(), Some("mod_a"));
    }

    #[test]
    fn a_saved_app_the_engine_does_not_hide_is_reported() {
        let saved: Vec<String> = ["com.bank", "com.game", "com.gone", "com.x.*"].map(String::from).into();
        let id = |a: &str| match a {
            "com.bank" => Some(vec![10123]),
            "com.game" => Some(vec![10456]),
            _ => Some(Vec::new()),
        };
        let run = |live: Option<&[u32]>| unapplied_hides(&saved, live, id);
        assert!(run(Some(&[10123, 1010456])).is_none(), "a clone's uid counts");
        let f = run(Some(&[10123])).unwrap();
        assert!(matches!(f.level, Level::Warn) && f.detail.starts_with("1 app(s)"), "{}", f.detail);
        assert!(!f.detail.contains("com."), "the names stay out of the report");
        assert!(matches!(run(None).unwrap().level, Level::Unmeasured));
        let glob = ["com.bank*".to_string(), "com.bank".to_string()];
        let f = unapplied_hides(&glob, Some(&[10123]), |a| Some(if a == "com.bank" { vec![10123] } else { vec![10123, 10124] }));
        assert!(f.unwrap().detail.starts_with("1 app(s)"), "an app only a pattern names counts, once");
        let f = unapplied_hides(&saved, Some(&[]), |_| None).unwrap();
        assert!(matches!(f.level, Level::Unmeasured));
    }

    #[test]
    fn lkm_guard_warnings_of_this_boot_are_reported() {
        let id = "8a1f\n";
        let f = lkm_guard_findings(
            "8a1f\nnomount: guard ghost     OFF (-2)\nnomount: 5 of 6 guards armed, 0 unavailable\n",
            id,
            0,
        );
        assert_eq!(f.len(), 1);
        assert!(matches!(f[0].level, Level::Warn));
        assert!(f[0].detail.contains("ghost"), "{}", f[0].detail);

        let f = lkm_guard_findings(
            "8a1f\nnomount: size guard: fcntl_setlk is inlined into the fcntl syscall on this kernel\n",
            id,
            0,
        );
        assert_eq!(f.len(), 1);
        assert!(matches!(f[0].level, Level::Info), "a kernel-shape gap is a note");

        let f = lkm_guard_findings(
            "8a1f\nnomount: xattr guard off: cannot probe vfs_getxattr (-2).\nnomount: ghost guard: cannot probe unix_find_other (-2).\n",
            id,
            0,
        );
        assert_eq!(f.iter().map(|x| matches!(x.level, Level::Warn)).collect::<Vec<_>>(), [true, false]);
        assert!(!f[1].detail.contains("every guard armed"), "{}", f[1].detail);

        let f = lkm_guard_findings(
            "8a1f\nnomount: module_mutex not resolvable - staying visible in /proc/modules\n",
            id,
            0,
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].check, "engine module listed in /proc/modules");

        assert!(lkm_guard_findings("8a1f\n", id, 0).is_empty(), "a clean load has only the id");
        assert!(lkm_guard_findings("77aa\nnomount: guard ghost OFF (-2)\n", id, 0).is_empty(), "stale");
        assert!(lkm_guard_findings("\nnomount: guard ghost OFF (-2)\n", "", 0).is_empty());
    }

    #[test]
    fn maps_guard_off_matters_only_with_injected_files() {
        let id = "8a1f";
        let body = "8a1f\nnomount: maps spoof off: show_vma_header_prefix is inlined into \
                    show_map_vma.\nnomount: guard maps      OFF (-2)\nnomount: 5 of 6 guards \
                    armed, 0 unavailable\n";
        let f = lkm_guard_findings(body, id, 0);
        assert_eq!(f.len(), 1);
        assert!(matches!(f[0].level, Level::Info));
        assert!(f[0].detail.starts_with("nothing is injected"), "{}", f[0].detail);

        let f = lkm_guard_findings(body, id, 3);
        assert!(matches!(f[0].level, Level::Warn), "files injected: the gap is live");

        let both = "8a1f\nnomount: guard maps      OFF (-2)\nnomount: guard ghost     OFF (-2)\n";
        assert!(matches!(lkm_guard_findings(both, id, 0)[0].level, Level::Warn));
    }
    use crate::nm::LiveKind;

    #[test]
    fn zygote_inherits_only_rules_a_hidden_app_is_not_served() {
        let rule = |t: &str, kind: LiveKind, public: bool, uid: u32| LiveRule {
            target: PathBuf::from(t),
            source: None,
            uid,
            kind,
            public,
            scoped: false,
            deny: Vec::new(),
            uid_end: 0,
        };
        let live = vec![
            rule("/system/fonts/NotoColorEmoji.ttf", LiveKind::Inject, false, 0),
            rule("/system/fonts/Roboto-Regular.ttf", LiveKind::Inject, true, 0),
            rule("/system/lib64/libfoo.so", LiveKind::Inject, false, 10123),
            rule("/system/etc/hosts", LiveKind::Inject, false, 0),
            rule("/system/framework/x.jar", LiveKind::Whiteout, false, 0),
        ];
        let mapped: HashSet<PathBuf> = [
            "/system/fonts/NotoColorEmoji.ttf",
            "/system/fonts/Roboto-Regular.ttf",
            "/system/lib64/libfoo.so",
            "/system/framework/x.jar",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        assert_eq!(zygote_inherited(&live, &mapped), vec![PathBuf::from("/system/fonts/NotoColorEmoji.ttf")]);
    }

    #[test]
    fn an_unlistable_engine_classifies_no_ghost_path_as_the_cloak_s_own() {
        assert!(engine_targets_of(Err(anyhow::anyhow!("nm exited 4"))).is_err());
        let got = engine_targets_of(Ok("/system/etc/hosts -> /data/adb/modules/M/hosts\n".into()))
            .expect("parsed");
        assert!(got.contains(Path::new("/system/etc/hosts")));
    }

    fn sample(attempted: usize, no_control: usize, unknown: usize, absent: usize, own: usize) -> GhostSample {
        GhostSample {
            attempted,
            no_control,
            unknown,
            absent,
            own_absent: own,
            own_listed: own + no_control,
            ..GhostSample::default()
        }
    }

    fn rows(s: &GhostSample) -> Vec<(Level, &'static str, String)> {
        ghost_sample_findings(s, "hidden uid 10213", || Some("blocked".to_string()))
            .into_iter()
            .map(|f| (f.level, f.check, f.detail))
            .collect()
    }

    #[test]
    fn a_ghost_entry_root_cannot_see_is_left_out_not_unprobed() {
        // The OP15 default list: two engine paths, /dev/socket/adbd, and the pattern
        // /adb/modules/ that exists for no one. It read "only partly verified" before.
        let r = rows(&sample(4, 1, 0, 3, 1));
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0].0, Level::Info);
        assert_eq!(r[0].1, "ghost cloak verified on this kernel");
        assert!(r[0].2.starts_with("3 of 3 sampled"), "{}", r[0].2);
        assert!(r[0].2.contains("1 listed entry exists for no one here"), "{}", r[0].2);
    }

    #[test]
    fn nothing_of_the_cloaks_own_existing_is_not_applicable_not_unmeasured() {
        // The default install: two engine paths and the /adb/modules/ pattern no one can see.
        let r = rows(&sample(3, 1, 0, 2, 0));
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0].0, Level::NotApplicable);
        assert_eq!(r[0].1, "ghost cloak has nothing of its own here");
        assert!(r[0].2.contains("1 listed entry exists for no one here"), "{}", r[0].2);
        // Only engine paths on the list.
        let r = rows(&sample(2, 0, 0, 2, 0));
        assert_eq!(r[0].0, Level::NotApplicable);
        let r = rows(&sample(1, 1, 0, 0, 0));
        assert_eq!(r[0].0, Level::NotApplicable);
    }

    #[test]
    fn a_cloak_only_path_that_exists_but_could_not_be_probed_stays_unmeasured() {
        let s = GhostSample { own_listed: 1, ..sample(3, 0, 1, 2, 0) };
        let r = rows(&s);
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0].0, Level::Unmeasured);
        assert_eq!(r[0].1, "ghost cloak coverage not tested");
    }

    #[test]
    fn an_unprobed_sample_still_keeps_the_report_incomplete() {
        let r = rows(&sample(4, 1, 1, 2, 1));
        assert_eq!(r[0].0, Level::Unmeasured);
        assert_eq!(r[0].1, "ghost cloak only partly verified");
        assert!(r[0].2.starts_with("2 of 3 sampled"), "{}", r[0].2);
        let r = rows(&sample(2, 0, 2, 0, 0));
        assert_eq!(r[0].0, Level::Unmeasured);
        assert_eq!(r[0].1, "ghost cloak not verified");
        assert!(r[0].2.ends_with(" blocked"), "{}", r[0].2);
    }

    #[test]
    fn a_visible_path_is_an_error_and_suppresses_the_clean_rows() {
        let mut s = sample(3, 0, 1, 1, 1);
        s.visible.push("/product/x".to_string());
        let r = rows(&s);
        let checks: Vec<&str> = r.iter().map(|x| x.1).collect();
        assert_eq!(checks, ["ghost cloak over-reaches", "ghost cloak only partly sampled"]);
        assert_eq!(r[0].0, Level::Error);
    }

    #[test]
    fn a_path_that_answers_unlike_a_missing_name_is_never_verified() {
        let mut s = sample(2, 0, 0, 1, 1);
        s.unlike.push("/dev/socket/adbd (connect EACCES vs ENOENT)".to_string());
        let r = rows(&s);
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0].0, Level::Warn);
        assert_eq!(r[0].1, "ghost cloak answers unlike a missing name");
        assert!(r[0].2.contains("connect EACCES vs ENOENT"), "{}", r[0].2);
    }

    #[test]
    fn only_rows_that_ran_for_both_names_are_compared() {
        let (e, a, x) = (libc::ENOENT as u32, libc::EACCES as u32, libc::EEXIST as u32);
        let hidden = [e, a, a, a, e];
        let never = [e, e, e, e, a];
        assert_eq!(
            unlike_rows(0b00011, &hidden, &never),
            ["connect EACCES vs ENOENT"],
            "unlink, rmdir and the create did not run where the app could write"
        );
        assert_eq!(unlike_rows(0b11111, &hidden, &never).len(), 4);
        assert!(unlike_rows(0b11111, &never, &never).is_empty());
        assert_eq!(unlike_rows(1 << 4, &[0, 0, 0, 0, x], &[0; 5]), ["O_CREAT|O_EXCL EEXIST vs success"]);
    }

    #[test]
    fn only_the_silently_broken_kinds_are_loud() {
        assert_eq!(Incompat::RomWrite.level(), Level::Warn);
        assert_eq!(Incompat::MagiskMirror.level(), Level::Warn);
        assert_eq!(Incompat::ImageBacked.level(), Level::Info);
        assert_eq!(verdict_of(&Level::Info).severity(), "info");
        assert_eq!(verdict_of(&Level::Warn).severity(), "attention");
    }

    #[test]
    fn a_capability_probe_is_not_an_image_backed_module() {
        assert_eq!(
            classify_incompat_line("if command -v nsenter >/dev/null 2>&1 \\"),
            None,
            "probing for a tool must not be reported as using it"
        );
        for probe in [
            "command -v losetup >/dev/null",
            "which nsenter >/dev/null 2>&1",
            "type -p unshare",
            "hash chroot 2>/dev/null",
            "if ! command -v losetup; then return; fi",
        ] {
            assert_eq!(classify_incompat_line(probe), None, "probe reported as use: {probe}");
        }
    }

    #[test]
    fn a_sourced_helper_is_followed() {
        assert_eq!(sourced_scripts(". $MODDIR/sh/compatible.sh"), vec!["sh/compatible.sh"]);
        assert_eq!(sourced_scripts("source ${MODPATH}/util_functions.sh"), vec!["util_functions.sh"]);
        assert_eq!(sourced_scripts(r#"sh "$MODDIR/rmlwk.sh" --update-hosts"#), vec!["rmlwk.sh"]);
        assert_eq!(
            sourced_scripts(". $MODDIR/a.sh
source $MODPATH/a.sh"),
            vec!["a.sh"]
        );
    }

    #[test]
    fn sourced_scripts_stays_inside_the_module() {
        for quiet in [
            ". /system/etc/somewhere.sh",       // absolute, not module-relative
            ". $MODDIR/../../etc/passwd",       // traversal
            "# . $MODDIR/commented.sh",         // comment
            "wish $MODDIR/notakeyword.sh",      // `sh ` inside another word
            "echo 'nothing to source here'",
        ] {
            assert!(sourced_scripts(quiet).is_empty(), "should not follow: {quiet}");
        }
    }

    #[test]
    fn a_module_that_binds_over_the_rom_is_named() {
        for real in [
            r#"mount --bind "$MODDIR/system/etc/hosts" /system/etc/hosts"#,
            "mount -o bind $MODDIR/hosts /system/etc/hosts",
            "mount -t overlay overlay -o lowerdir=/system/etc:$MODDIR/etc /system/etc",
            "mount --rbind $MODDIR/fonts /system/fonts",
        ] {
            assert_eq!(
                classify_incompat_line(real),
                Some(Incompat::SelfMount),
                "missed a real self-mount: {real}"
            );
        }
    }

    #[test]
    fn a_runtime_target_still_reads_as_a_self_mount() {
        // aw882xx-enhance: the target comes out of a find loop, so no ROM path is
        // ever written on the mount line.
        let aw = concat!(
            "ANY_DIR=\"/dev/anyfs\"\n",
            "overlay_mount_file() {\n",
            "    local target=\"$1\"\n",
            "    local upper=\"$ANY_DIR/upper$target\"\n",
            "    mount --bind \"$upper\" \"$target\"\n",
            "}\n",
            "wait_for_path \"/odm/etc\"\n",
        );
        // AutoSystemBoost: the bind is a two-argument helper, and the only literal
        // ROM path in the file is a case pattern.
        let asb = concat!(
            "_bind() { mount --bind \"$1\" \"$2\"; }\n",
            "case \"$1\" in\n",
            "  */odm/etc/camera/*) _rel=\"${1#*/odm/etc/camera/}\" ;;\n",
            "esac\n",
        );
        for (name, body) in [("aw882xx-enhance", aw), ("AutoSystemBoost", asb)] {
            assert!(
                unresolved_rom_self_mount(body, &HashMap::new()).is_some(),
                "missed the runtime-target self-mount in {name}"
            );
        }
    }

    #[test]
    fn an_unresolved_bind_outside_the_rom_is_not_a_self_mount() {
        for (why, body) in [
            ("binds only inside /data", "mount --bind /data/adb/foo /data/local/tmp/bar\n"),
            (
                "a scratch dir named after a partition is not that partition",
                "mount --bind \"$a\" \"$b\"\nPATCHED=/data/adb/asb/odm_patched\n",
            ),
            ("the bind is a probe it undoes", "mount --bind /x /y && umount /y\necho /odm\n"),
            ("no mount at all", "echo \"--bind\" >/odm/nope\n"),
        ] {
            assert_eq!(
                unresolved_rom_self_mount(body, &HashMap::new()),
                None,
                "false positive: {why}"
            );
        }
    }

    #[test]
    fn a_partition_lookalike_directory_is_not_a_rom_root() {
        assert!(mentions_rom_root("cp x /odm/etc/y"));
        assert!(mentions_rom_root("wait_for_path \"/odm\""));
        assert!(!mentions_rom_root("d=/data/adb/asb/odm_patched"));
        assert!(!mentions_rom_root("d=/data/vendor_de/x"));
    }

    #[test]
    fn a_bind_through_a_variable_is_resolved() {
        let script = concat!(
            "#!/system/bin/sh
",
            "system_hosts=\"/system/etc/hosts\"
",
            "hosts_file=\"$MODDIR/system/etc/hosts\"
",
            "mount --bind \"$hosts_file\" \"$system_hosts\" || {
",
        );
        let vars = rom_path_vars(script);
        assert_eq!(vars.get("system_hosts").map(String::as_str), Some("/system/etc/hosts"));
        assert!(!vars.contains_key("hosts_file"), "a module-tree path must not be taken for a ROM path");

        let line = r#"mount --bind "$hosts_file" "$system_hosts" || {"#;
        assert_eq!(classify_incompat_line(line), None, "precondition: unresolved, it is invisible");
        assert_eq!(
            classify_incompat_line(&expand_rom_vars(line, &vars)),
            Some(Incompat::SelfMount),
            "resolved, Re-Malwack's real bind must be named"
        );
    }

    #[test]
    fn overlapping_variable_names_expand_longest_first() {
        let vars = rom_path_vars("hosts=/system/etc/hosts
hosts_file=/system/etc/hosts.d/x
");
        assert_eq!(
            expand_rom_vars("mount --bind $hosts_file /tmp/x", &vars),
            "mount --bind /system/etc/hosts.d/x /tmp/x"
        );
    }

    #[test]
    fn the_fd_allowlist_tally_counts_only_injects() {
        assert!(fd_note_applies(crate::nm::LiveKind::Inject));
        assert!(
            !fd_note_applies(crate::nm::LiveKind::Whiteout),
            "a whiteout is a deletion, not an injected file"
        );
        assert!(
            !fd_note_applies(crate::nm::LiveKind::VirtualDir),
            "a virtual dir is a directory the engine made, not an injected file"
        );
    }

    #[test]
    fn a_convergence_symlink_is_not_counted_as_shipped_content() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::create_dir_all(root.join("product/app")).unwrap();
        std::fs::write(root.join("product/app/Foo"), b"x").unwrap();
        std::fs::create_dir_all(root.join("system")).unwrap();
        symlink("../product", root.join("system/product")).unwrap();
        symlink("Foo", root.join("product/app/Bar")).unwrap();

        assert_eq!(
            count_files(&root.join("product"), 0),
            2,
            "one file plus one leaf symlink"
        );
        assert_eq!(
            count_files(&root.join("system"), 0),
            0,
            "a symlink to a directory is the convergence link, not shipped content"
        );
    }

    #[test]
    fn a_dangling_symlink_still_counts_as_shipped_content() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("product")).unwrap();
        symlink("nowhere", d.path().join("product/Gone")).unwrap();
        assert_eq!(count_files(&d.path().join("product"), 0), 1);
    }

    #[test]
    fn a_hit_inside_a_sourced_helper_is_marked_conditional() {
        for entry in ENTRY_SCRIPTS {
            assert_eq!(
                reached_only_if_sourced(entry),
                "",
                "{entry} is run by the manager; nothing is conditional about it"
            );
        }
        for helper in ["mountify.sh", "sh/compatible.sh", "lib/mount.sh"] {
            assert!(
                reached_only_if_sourced(helper).contains("SOURCES"),
                "{helper} is only reached through a `.`, and the report has to say so"
            );
        }
    }

    #[test]
    fn a_dir_rule_is_sampled_through_its_first_child() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(first_child(d.path()), None);
        std::fs::write(d.path().join("b"), "").unwrap();
        std::fs::write(d.path().join("a"), "").unwrap();
        assert_eq!(first_child(d.path()), Some(d.path().join("a")));
    }

    #[test]
    fn the_ghost_table_parser_separates_empty_from_unparseable() {
        let (p, u) = parse_ghost_tables("u 10123
p /system/app/Foo/Foo.apk
p /product/x.apk
");
        assert_eq!(u, vec![10123]);
        assert_eq!(p.len(), 2, "both p-lines parse");

        let (p, u) = parse_ghost_tables("");
        assert!(p.is_empty() && u.is_empty(), "empty input yields empty tables");

        let drift = "path=/system/app/Foo/Foo.apk
uid=10123
";
        let (p, u) = parse_ghost_tables(drift);
        assert!(
            p.is_empty() && u.is_empty(),
            "drifted grammar parses to nothing - the caller cannot tell this from 'no ghosts' \
             without checking the raw text, and doctor.rs does"
        );
        assert!(!drift.trim().is_empty(), "...and the raw text is what distinguishes them");

        let (p, _) = parse_ghost_tables("p not/absolute
");
        assert!(p.is_empty(), "only absolute paths are accepted");

        // OP13R, root-granted apps and no hide list: only the conceal table is listed.
        let conceal = "c 2000\nc 10429\nc 10622\nc 12000\n";
        let (p, u) = parse_ghost_tables(conceal);
        assert!(p.is_empty() && u.is_empty());
        assert_eq!(ghost_conceal_rows(conceal), 4, "a conceal-only list is not unparseable");
        assert_eq!(ghost_conceal_rows(drift), 0);
    }

    #[test]
    fn the_kernel_umount_note_depends_on_whether_binds_exist() {
        let src = include_str!("doctor.rs");
        let at = src
            .find("check: \"manager kernel umount ON\",")
            .expect("finding gone or renamed");
        let unknown_at = src
            .find("check: \"manager kernel umount unknown\",")
            .expect("finding gone or renamed");
        let end = unknown_at
            + src[unknown_at..]
                .find("    let nm = Nm::new();")
                .expect("the statement after the umount findings moved; re-bind this test");
        assert!(
            end - unknown_at < 4_000,
            "the 'unknown' block measured {} bytes - that is the whole function again, not one \
             finding, so the assertions below prove nothing",
            end - unknown_at
        );
        for (what, block) in [("ON", &src[at..unknown_at]), ("unknown", &src[unknown_at..end])] {
            assert!(
                block.contains("crate::bind::tracked_result()"),
                "{what}: the note must read the live bind record, not assert that there are \
                 none -- and through the FALLIBLE reader, so an unreadable binds.list is not \
                 rendered as zero binds"
            );
            assert!(
                block.contains("Err(e) =>"),
                "{what}: an unreadable binds.list needs its own arm. This string is the WebUI \
                 manager banner's whole text, and a read error must not print as \"Nothing the \
                 Suite serves on this device is a mount\""
            );
        }
        assert!(
            src[at..unknown_at].contains("hide those") || src[at..unknown_at].contains("does hide"),
            "with binds present it must say the switch would hide them"
        );
    }

    #[test]
    fn findings_no_detector_can_see_are_notes() {
        let src = include_str!("doctor.rs");
        for name in [
            "my_* served by injection",
            "manager kernel umount ON",
            "manager kernel umount unknown",
        ] {
            let at = src
                .find(&format!("check: \"{name}\","))
                .unwrap_or_else(|| panic!("{name}: finding gone or renamed - keep the rule with it"));
            let before = &src[at.saturating_sub(200)..at];
            assert!(
                before.contains("level: Level::Info,"),
                "{name} is invisible to every detector and changes nothing an app can \
                 observe; it must not be a warning"
            );
        }
    }

    #[test]
    fn when_the_my_hookless_marker_comes_back_depends_on_the_writer() {
        assert!(
            marker_returns_when(&["post-fs-data.sh".into()]).contains("next boot"),
            "a boot script really does re-create it every boot"
        );
        assert!(
            marker_returns_when(&["service.sh".into(), "stage_overrides.sh".into()])
                .contains("next boot"),
            "any boot script among the writers means it comes back at boot"
        );
        let helper = marker_returns_when(&["stage_overrides.sh".into()]);
        assert!(
            !helper.contains("next boot"),
            "an action helper must not be described as a boot script: {helper}"
        );
        assert!(
            helper.contains("action button"),
            "say what does bring it back instead: {helper}"
        );
    }

    #[test]
    fn a_module_that_ships_content_and_serves_nothing_is_named() {
        assert_eq!(unserved_reason(&["skip_mount".into()], false), Some("skip_mount"));
        assert_eq!(unserved_reason(&[], false), Some("none"));
    }

    #[test]
    fn a_disabled_or_served_module_is_not_a_finding() {
        assert_eq!(unserved_reason(&["disable".into()], false), None);
        assert_eq!(unserved_reason(&["remove".into()], false), None);
        assert_eq!(unserved_reason(&[], true), None);
        assert_eq!(unserved_reason(&["skip_mount".into()], true), None);
        assert_eq!(unserved_reason(&["skip_mount".into(), "remove".into()], false), None);
    }

    #[test]
    fn my_partitions_are_not_invisible() {
        assert_eq!(
            classify_incompat_line(
                "mount --bind $MODDIR/my_product/media/bootanimation/ /my_product/media/bootanimation/"
            ),
            Some(Incompat::SelfMount),
            "the real OP11 line that went unreported"
        );
        assert_eq!(
            classify_incompat_line("cp /data/x /my_stock/etc/foo.xml"),
            Some(Incompat::RomWrite)
        );
        assert_eq!(
            classify_incompat_line("rm -rf /my_region/app/Bar"),
            Some(Incompat::RomWrite)
        );
        assert_eq!(
            classify_incompat_line("mount -o rw,remount /my_bigball"),
            Some(Incompat::RomWrite)
        );
        let vars = rom_path_vars("boot_dir=\"/my_product/media/bootanimation\"\n");
        assert_eq!(vars.get("boot_dir").map(String::as_str), Some("/my_product/media/bootanimation"));
    }

    #[test]
    fn a_wider_partition_list_does_not_over_match() {
        for quiet in [
            "mount --bind /data/x /systemfoo/y",
            "mount --bind /data/x /my_productfoo/y",
            "cp /data/x /notsystem/y",
            "mount --bind $MODDIR/my_product/a $MODDIR/my_product/b",
        ] {
            assert_eq!(classify_incompat_line(quiet), None, "over-counted: {quiet}");
        }
        assert_eq!(
            classify_incompat_line("mount --bind $MODDIR/x /system_ext/etc/y"),
            Some(Incompat::SelfMount)
        );
    }

    #[test]
    fn self_mount_does_not_over_count() {
        for quiet in [
            r#"ui_print "- Setting up mount hosts...""#,
            r#"echo "failed to mount $hosts_file to $system_hosts""#,
            "# mount IDs start with 500k or 2b",
            "umount /system/etc/hosts",
            "mount --bind /dev/null /system/etc/hosts && umount /system/etc/hosts",
            "mount --bind $MODDIR/a $MODDIR/b",
            "mount -o bind /data/adb/foo /data/adb/bar",
            "mount --bind /data/x /systemfoo/y",
        ] {
            assert_eq!(classify_incompat_line(quiet), None, "over-counted: {quiet}");
        }
    }

    #[test]
    fn the_incompat_scanner_sees_what_it_missed_and_stops_accusing_what_it_should_not() {
        let real = "umount /system/etc/hosts 2>/dev/null; mount --bind $MODDIR/hosts /system/etc/hosts";
        assert_eq!(classify_incompat_line(real), Some(Incompat::SelfMount), "missed: {real}");
        for real in [
            "mkdir -p /system/etc/foo",
            "echo 1 > /system/etc/foo",
            "printf 'x' >> /system/build.prop",
            "sed -i s/a/b/ /system/build.prop",
            "install -m 644 $MODDIR/x /system/etc/x",
            "mount -o remount,rw /system/",
        ] {
            assert_eq!(classify_incompat_line(real), Some(Incompat::RomWrite), "missed: {real}");
        }

        for quiet in [
            r#"cp "$MODDIR/foo" "$TMPDIR/foo"   # replaces /system/etc/foo"#,
            r#"ui_print "nsenter is not available""#,
            r#"echo "run losetup first""#,
        ] {
            assert_eq!(classify_incompat_line(quiet), None, "over-counted: {quiet}");
        }

        for real in [
            "/system/bin/nsenter --mount=/proc/1/ns/mnt sh",
            "LOOP=\"$(/system/bin/losetup -sf \"$F\")\"",
        ] {
            assert_eq!(classify_incompat_line(real), Some(Incompat::ImageBacked), "missed: {real}");
        }
    }

    #[test]
    fn an_nsenter_replicated_bind_stays_image_backed() {
        assert_eq!(
            classify_incompat_line("nsenter -t 1 -m -- mount --bind $MODDIR/etc /system/etc"),
            Some(Incompat::ImageBacked)
        );
        assert_eq!(
            classify_incompat_line(
                "/system/bin/nsenter --mount=/proc/$zp/ns/mnt -- /bin/mount --rbind $SYS_CERT /system/etc/security/cacerts"
            ),
            Some(Incompat::ImageBacked)
        );
    }

    #[test]
    fn real_image_backed_modules_are_still_named() {
        assert_eq!(
            classify_incompat_line("mount -o loop $MODDIR/so.img /data/adb/tmp/so_mount"),
            Some(Incompat::ImageBacked)
        );
        assert_eq!(
            classify_incompat_line("LOOP_DEV=\"$(/system/bin/losetup -sf \"$MODFILEMOUNTED\")\""),
            Some(Incompat::ImageBacked)
        );
        for real in ["chroot /data/local/tmp/rootfs sh", "nsenter --mount=/proc/1/ns/mnt sh", "mkfs.ext4 img"] {
            assert_eq!(classify_incompat_line(real), Some(Incompat::ImageBacked), "missed: {real}");
        }
    }

    #[test]
    fn probing_then_using_on_one_line_still_counts() {
        assert_eq!(
            classify_incompat_line("command -v losetup >/dev/null && losetup -sf $IMG"),
            Some(Incompat::ImageBacked)
        );
    }

    #[test]
    fn no_explanation_carries_a_raw_newline() {
        for k in [
            Incompat::RomWrite,
            Incompat::MagiskMirror,
            Incompat::ImageBacked,
            Incompat::SelfMount,
        ] {
            assert!(
                !k.explain().contains('\n'),
                "{:?}.explain() carries a raw newline - use a `\\` continuation, not `\\n`",
                k
            );
            assert!(!k.check().contains('\n'), "{k:?}.check() carries a raw newline");
            assert!(!k.explain().contains("   "), "{k:?}.explain() carries collapsed indentation");
        }
    }

    #[test]
    fn rm_is_seen_at_the_start_of_a_line_and_after_a_word() {
        assert_eq!(
            classify_incompat_line("rm -rf /system/app/Foo"),
            Some(Incompat::RomWrite),
            "a line that begins with rm was the miss"
        );
        assert_eq!(
            classify_incompat_line("su -c rm -rf /system/app/Foo"),
            Some(Incompat::RomWrite)
        );
        assert_eq!(classify_incompat_line("set_perm /system/bin/foo 0 0 0755"), None);
        assert_eq!(classify_incompat_line("perm /system/bin/foo"), None);
        assert_eq!(classify_incompat_line("rm -rf /data/adb/foo"), None);
    }

    #[test]
    fn the_older_precision_fixes_still_hold() {
        assert_eq!(classify_incompat_line("set_perm /system/bin/foo 0 0 0755"), None);
        assert_eq!(
            classify_incompat_line("cp /system/etc/hosts $MODPATH/system/etc/hosts"),
            None
        );
        assert_eq!(
            classify_incompat_line("cp /data/x /system/etc/hosts"),
            Some(Incompat::RomWrite)
        );
    }

    #[test]
    fn copying_out_of_the_rom_is_not_a_rom_write() {
        assert_eq!(
            classify_incompat_line(
                r#"su -c "cp -r /system/system/etc/device_features/* /data/adb/HyperUnlocked/bakxml/""#
            ),
            None
        );
        assert_eq!(classify_incompat_line("cp -r /product/etc/x /data/local/tmp/"), None);
        assert_eq!(
            classify_incompat_line("cp $MODDIR/system/etc/security/cacerts/* /system/etc/security/cacerts/"),
            Some(Incompat::RomWrite)
        );
        assert_eq!(
            classify_incompat_line("mount -o rw,remount -t auto /system || mount /system;"),
            Some(Incompat::RomWrite)
        );
    }

    fn wo(module: &str, marker: &str, target: &str) -> PlanEntry {
        PlanEntry {
            module: module.to_string(),
            target: PathBuf::from(target),
            source: PathBuf::from(marker),
            kind: PlanKind::Whiteout,
        }
    }

    #[test]
    fn expansions_are_grouped_by_their_marker() {
        let mut plan = vec![
            wo("m", "/data/adb/modules/m/system/etc/x/.replace", "/system/etc/x/a"),
            wo("m", "/data/adb/modules/m/system/etc/x/.replace", "/system/etc/x/b"),
            wo("m", "/data/adb/modules/m/system/etc/x/.replace", "/system/etc/x/c"),
            wo("m", "/data/adb/modules/m/system/app/Foo", "/system/app/Foo"),
        ];
        plan.push(PlanEntry {
            module: "m".into(),
            target: PathBuf::from("/system/etc/x/mine.xml"),
            source: PathBuf::from("/data/adb/modules/m/system/etc/x/mine.xml"),
            kind: PlanKind::Inject,
        });

        let got = expansions_by_marker(&plan);
        assert_eq!(got.len(), 2, "one .replace group + one char device");
        assert_eq!(got[0].2, 3);
        assert!(got[0].0.ends_with(".replace"));
        assert_eq!(got[1].2, 1);
    }

    fn inj(module: &str, target: &str, source: &str) -> PlanEntry {
        PlanEntry {
            module: module.to_string(),
            target: PathBuf::from(target),
            source: PathBuf::from(source),
            kind: PlanKind::Inject,
        }
    }

    #[test]
    fn a_plan_and_a_rule_set_that_disagree_are_a_finding() {
        let plan = vec![
            inj("m", "/system/etc/a", "/data/adb/modules/m/system/etc/a"),
            inj("m", "/system/etc/served-by-nobody", "/data/adb/modules/m/system/etc/x"),
        ];
        let live = crate::nm::parse_list(
            "/system/etc/a -> /data/adb/modules/m/system/etc/a
             /system/etc/stray -> /data/adb/modules/gone/system/etc/stray
",
        );
        let empty = HashSet::new();
        let f = reconcile_plan_and_live(&plan, &live, Some(&empty), Some(&empty), &HashSet::new());
        let checks: Vec<&str> = f.iter().map(|x| x.check).collect();
        assert!(checks.contains(&"planned rule not live"), "{checks:?}");
        assert!(checks.contains(&"live rule the plan cannot account for"), "{checks:?}");
        assert!(!checks.contains(&"live rule disagrees with the plan"), "{checks:?}");
    }

    #[test]
    fn my_partition_drift_is_a_reboot_not_a_reload() {
        let plan = vec![
            inj("m", "/my_product/etc/x.xml", "/data/adb/modules/m/my_product/etc/x.xml"),
            inj("m", "/system/etc/my_feature.xml", "/data/adb/modules/m/system/etc/my_feature.xml"),
        ];
        let live = crate::nm::parse_list(
            "/my_stock/app/Gone (whiteout)
",
        );
        let empty = HashSet::new();
        let f = reconcile_plan_and_live(&plan, &live, Some(&empty), Some(&empty), &HashSet::new());
        let boot = f.iter().find(|x| x.check == "my_* changes wait for the next boot").expect("reboot row");
        assert!(matches!(boot.level, Level::Reboot));
        assert!(boot.detail.contains("/my_product/etc/x.xml") && boot.detail.contains("/my_stock/app/Gone"));
        let missing = f.iter().find(|x| x.check == "planned rule not live").expect("reload row");
        assert!(missing.detail.contains("/system/etc/my_feature.xml"), "{}", missing.detail);
        assert!(!missing.detail.contains("/my_product/"), "{}", missing.detail);
        assert!(f.iter().all(|x| x.check != "live rule the plan cannot account for"));
    }

    #[test]
    fn a_my_partition_rule_the_boot_pass_tried_is_a_warning() {
        let plan = vec![inj("m", "/my_product/etc/x.xml", "/data/adb/modules/m/my_product/etc/x.xml")];
        let rec = |k: char| -> HashSet<(char, PathBuf, PathBuf)> {
            [(
                k,
                PathBuf::from("/my_product/etc/x.xml"),
                PathBuf::from("/data/adb/modules/m/my_product/etc/x.xml"),
            )]
            .into_iter()
            .collect()
        };
        let empty = HashSet::new();
        let f = reconcile_plan_and_live(&plan, &[], Some(&empty), Some(&empty), &rec('i'));
        assert_eq!(f.len(), 1, "{:?}", f.iter().map(|x| x.check).collect::<Vec<_>>());
        assert_eq!(f[0].check, "my_* rule the boot pass could not apply");
        assert_eq!(f[0].level, Level::Warn);
        let f = reconcile_plan_and_live(&plan, &[], Some(&empty), Some(&empty), &rec('w'));
        assert_eq!(f[0].check, "my_* changes wait for the next boot", "the boot planned a whiteout there");
    }

    #[test]
    fn durable_absorbed_and_per_uid_rules_are_not_unexplained() {
        let plan = vec![inj("m", "/system/etc/a", "/data/adb/modules/m/system/etc/a")];
        let live = crate::nm::parse_list(
            "/system/etc/a -> /data/adb/modules/m/system/etc/a
             /system/etc/hidden (whiteout)
             /product/app/X/X.apk -> /data/adb/rvhc/x.apk
             /system/etc/b -> /data/adb/modules/m/system/etc/b [UID: 10123]
             /system/etc/nmt (virtual dir)
",
        );
        let durable: HashSet<PathBuf> = [PathBuf::from("/system/etc/hidden")].into_iter().collect();
        let absorbed: HashSet<PathBuf> =
            [PathBuf::from("/product/app/X/X.apk")].into_iter().collect();
        let f = reconcile_plan_and_live(&plan, &live, Some(&durable), Some(&absorbed), &HashSet::new());
        assert!(f.is_empty(), "{:?}", f.iter().map(|x| x.detail.as_str()).collect::<Vec<_>>());
    }

    #[test]
    fn a_live_rule_naming_another_source_is_an_error() {
        let plan = vec![inj("winner", "/system/etc/a", "/data/adb/modules/winner/system/etc/a")];
        let live = crate::nm::parse_list("/system/etc/a -> /data/adb/modules/loser/system/etc/a
");
        let empty = HashSet::new();
        let f = reconcile_plan_and_live(&plan, &live, Some(&empty), Some(&empty), &HashSet::new());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].check, "live rule disagrees with the plan");
        assert_eq!(f[0].level, Level::Error);
    }

    #[test]
    fn an_unreadable_exemption_list_is_unmeasured_not_clean() {
        let plan: Vec<PlanEntry> = Vec::new();
        let live = crate::nm::parse_list("/system/etc/hidden (whiteout)
");
        let f = reconcile_plan_and_live(&plan, &live, None, None, &HashSet::new());
        assert_eq!(f.len(), 1, "no extra-rule accusation may be made: {:?}", f[0].detail);
        assert_eq!(f[0].check, "live rules not fully accounted for");
        assert_eq!(f[0].level, Level::Unmeasured);
        assert_eq!(
            verdict_of(&f[0].level),
            Verdict::Unmeasured,
            "and it must reach the report as Unmeasured, so `complete()` goes false"
        );
    }

    #[test]
    fn expansion_levels_escalate_but_never_refuse() {
        assert_eq!(expansion_level(1), None);
        assert_eq!(expansion_level(15), None);
        assert_eq!(expansion_level(49), None);
        assert_eq!(expansion_level(75), Some(Level::Info));
        assert_eq!(expansion_level(199), Some(Level::Info));
        assert_eq!(expansion_level(224), Some(Level::Info));
        assert_eq!(expansion_level(20_000), Some(Level::Info), "no count is an alarm");
    }

    #[test]
    fn a_shipped_image_is_named_relative_to_its_module() {
        let base = std::env::temp_dir().join("nm-doctor-img-test");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("common")).unwrap();
        std::fs::write(base.join("common/rootfs.img"), b"x").unwrap();
        assert_eq!(
            find_shipped_image(&base, &base, 0).as_deref(),
            Some("common/rootfs.img")
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    fn on(target: &str, module: &str, disposition: crate::absorb::Disposition) -> crate::absorb::Surveyed {
        crate::absorb::Surveyed {
            target: target.into(),
            source: format!("/data/adb/modules/{module}/f").into(),
            disposition,
        }
    }

    #[test]
    fn one_module_with_many_mounts_is_one_row() {
        use crate::absorb::Disposition;
        // Issue 101: 16 rows with the same sentence.
        let mut v: Vec<_> = (0..16)
            .map(|i| on(&format!("/apex/com.android.tzdata/{i}"), "tzroller", Disposition::Leaking("not a ROM partition")))
            .collect();
        v.push(on("/system/etc/a", "other", Disposition::Redundant));
        v.push(on("/system/etc/b", "tzroller", Disposition::Absorb));
        let f = mount_findings(&v, false);
        let rows: Vec<(&str, Option<&str>)> = f.iter().map(|x| (x.check, x.owner.as_deref())).collect();
        assert_eq!(rows, [(CANNOT_TAKE, Some("tzroller")), (NOT_ABSORBED, Some("other")), (NOT_ABSORBED, Some("tzroller"))]);
        let d = &f[0].detail;
        assert!(d.starts_with("tzroller keeps 16 mounts NoMount cannot take over. Apps can see them."), "{d}");
        assert!(d.contains("/apex/com.android.tzdata/0, ") && d.contains("and 13 more"), "{d}");
    }

    #[test]
    fn an_app_file_an_older_engine_leaves_mounted_is_a_note() {
        use crate::absorb::{Disposition, APP_MOUNT_LEFT};
        let apk = "/data/app/~~a==/com.yt-b==/base.apk";
        let app = |old: bool| {
            on(apk, "rvx", if old { Disposition::Leaking(APP_MOUNT_LEFT) } else { Disposition::Absorb })
        };
        let f = mount_findings(&[app(true), on("/system/etc/a", "rvx", Disposition::Absorb)], true);
        assert_eq!(f.len(), 1, "two reasons, one row");
        assert!(f[0].detail.contains(APP_MOUNT_LEFT), "takeover off is not why: {}", f[0].detail);
        let rows = |old| {
            let f = mount_findings(&[app(old), on("/system/etc/a", "rvx", Disposition::Absorb)], false);
            f.iter().map(|x| (x.check, verdict_of(&x.level), x.detail.contains(apk))).collect::<Vec<_>>()
        };
        assert_eq!(rows(true), [(LEFT, Verdict::Note, true), (NOT_ABSORBED, Verdict::Warn, false)]);
        assert_eq!(rows(false), [(NOT_ABSORBED, Verdict::Warn, true)], "a newer engine takes both");
        let there = |old| {
            let e = crate::absorb::Elsewhere { seen_in: "zygote64 (pid 7)".into(), pid: "7".into(), mount: app(old) };
            let f = elsewhere_findings(&[e], false).remove(0);
            (verdict_of(&f.level), f.detail.contains(APP_MOUNT_LEFT))
        };
        assert_eq!((there(true), there(false)), ((Verdict::Note, true), (Verdict::Warn, false)));
    }

    #[test]
    fn two_modules_with_the_same_files_are_one_row_that_names_the_winner() {
        let e = |t: &str, m: &str, kind| PlanEntry {
            kind,
            target: t.into(),
            source: format!("/data/adb/modules/{m}{t}").into(),
            module: m.into(),
        };
        let c = |t: &str, winner: &str, losers: &[&str]| crate::mount::Collision {
            target: t.into(),
            winner: winner.into(),
            losers: losers.iter().map(|l| l.to_string()).collect(),
        };
        let mut plan = Vec::new();
        let mut hits = Vec::new();
        for i in 0..200 {
            let t = format!("/system/fonts/{i:03}.ttf");
            plan.push(e(&t, "font_a", PlanKind::Inject));
            plan.push(e(&t, "font_b", PlanKind::Inject));
            hits.push(c(&t, "font_b", &["font_a", "font_a"]));
        }
        for m in ["debloat_a", "debloat_b"] {
            plan.push(e("/system/app/X", m, PlanKind::Whiteout));
        }
        hits.push(c("/system/app/X", "debloat_b", &["debloat_a"]));
        let f = claimed_twice(&plan, hits);
        assert_eq!(f.len(), 1, "one pair, and two modules that hide the same path agree");
        assert_eq!(f[0].owner.as_deref(), Some("font_b, font_a"));
        assert!(f[0].detail.starts_with("font_b and font_a change the same 200 file(s). The version from font_b is used"), "{}", f[0].detail);
        assert!(f[0].detail.ends_with("and 197 more"), "{}", f[0].detail);
    }

    #[test]
    fn reload_and_take_over_are_buttons_where_they_settle_the_row() {
        use crate::absorb::Disposition;
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("f"), "x").unwrap();
        let mut folder = on("/product/etc/d", "folders", Disposition::Absorb);
        folder.source = d.path().into();
        let taken = |s| taken_by_absorb(&s, |_| true);
        assert!(!taken(folder), "needs --include-dirs");
        assert!(!taken(on("/my_product/etc/x", "m", Disposition::Redundant)), "only at boot");
        assert!(!taken(on("/apex/x", "m", Disposition::Leaking("no"))));
        assert!(taken(on("/system/etc/x", "m", Disposition::Absorb)));
        assert!(taken(on("/system/etc/x", "m", Disposition::Redundant)));
        let twin = on("/mnt/x", "m", Disposition::Redundant);
        assert!(!taken_by_absorb(&twin, |t| t != Path::new("/mnt/x")), "its rule is on a my_* path");

        let row = |name, owner: &str| Check::new(Section::Plan, "x", name, Verdict::Warn, "e").owner(owner);
        let mut c = vec![row(NOT_LIVE, "a"), row(NOT_ABSORBED, "m"), row(NOT_ABSORBED, "folders"), row(CANNOT_TAKE, "m")];
        attach_fixes(&mut c, &[], &[], &[Some("m".to_string())]);
        let got: Vec<Vec<(&str, String)>> =
            c.iter().map(|c| c.fixes.iter().map(|f| (f.label, f.args.join(" "))).collect()).collect();
        assert_eq!(got, [vec![("Reload", "reload".to_string())], vec![("Take over", "absorb".to_string())], vec![], vec![]]);
        assert!(!c[1].fixes[0].confirm.is_empty());
    }

    #[test]
    fn a_rows_id_follows_the_module_not_its_place_in_the_report() {
        let row = |check, owner: &str, detail: &str| Finding {
            owner: Some(owner.into()),
            level: Level::Warn,
            check,
            detail: detail.into(),
        };
        let ids = |f: Vec<Finding>| to_checks(f).into_iter().map(|c| c.id).collect::<Vec<_>>();
        let (a, b) = ("my_mod", "my-mod");
        let both = ids(vec![row(UNSERVED, a, "3 file(s)"), row(UNSERVED, b, "9 file(s)")]);
        assert_eq!(both, ["module-content-not-served-my_mod", "module-content-not-served-my-mod"]);
        assert_eq!(ids(vec![row(UNSERVED, b, "10 file(s)")]), both[1..], "the other row is gone");
        let pair = |o| ids(vec![row("target claimed twice", o, "x")]).remove(0);
        assert_eq!(pair("font_b, font_a"), "target-claimed-twice-font_b+font_a");
        assert_ne!(pair("a-b, c"), pair("a, b-c"), "a dash can be part of a name");
        for one in ["a-b", "1.a-1.b"] {
            assert_ne!(pair("a, b"), pair(one), "two modules, or one");
        }
        let missing = |mods: [&str; 5]| {
            let plan: Vec<PlanEntry> = mods
                .iter()
                .map(|m| PlanEntry {
                    kind: PlanKind::Inject,
                    target: format!("/system/etc/{m}").into(),
                    source: "/x".into(),
                    module: m.to_string(),
                })
                .collect();
            let none = HashSet::new();
            let f = reconcile_plan_and_live(&plan, &[], Some(&none), Some(&none), &HashSet::new());
            to_checks(f).remove(0)
        };
        let (one, other) = (missing(["a", "b", "c", "d", "e"]), missing(["a", "b", "c", "x", "y"]));
        assert_ne!(one.id, other.id, "the modules past the third count too");
        assert_eq!(one.owner.as_deref(), Some("a, b, c and 2 more"));
        assert_ne!(pair("font_b, font_a"), pair("font_a, font_b"), "the other one wins");
        let sampled = |p: &str| {
            ids(vec![Finding {
                owner: None,
                level: Level::Warn,
                check: "ghost cloak answers unlike a missing name",
                detail: format!("2 of 16 sampled path(s) hide from `stat`: {p}"),
            }])
        };
        assert_eq!(sampled("/data/adb/a"), sampled("/data/adb/b"));
    }

    fn kinds_in(script: &str) -> Vec<Incompat> {
        classify_script(script, &rom_path_vars(script)).into_iter().map(|(k, _)| k).collect()
    }

    #[test]
    fn a_script_that_asks_for_the_mirror_does_not_need_it() {
        // Sui and sensitive_props, word for word.
        for t in [
            "if [ ! -e \"$(magisk --path)/.magisk/mirror/sepolicy.rules/$MODULE_ID/sepolicy.rule\" ]; then",
            "[ -d \"$MAGISKTMP/.magisk/mirror/early-mount/initrc.d\" ] && cp -Tf \"$MODPATH/oem.rc\" \"$MAGISKTMP/.magisk/mirror/early-mount/initrc.d/oem.rc\"",
        ] {
            assert_eq!(kinds_in(t), [], "{t}");
        }
        for t in [
            "[ -d \"$MAGISKTMP/.magisk/mirror/system\" ] || exit 1",
            "[ ! -d \"$MAGISKTMP/.magisk/mirror/system\" ] && exit",
            "if [ ! -d \"$MAGISKTMP/.magisk/mirror/system\" ]; then abort \"no mirror\"; fi",
            "[ -d \"$MAGISKTMP/.magisk/mirror/system\" ] || { echo \"Can't go on\"; exit 1; }",
            "[ -d \"$MAGISKTMP/.magisk/mirror/system\" ] || { echo \"Can't \\\"go on\"; exit 1; }",
            "[ -d \"$MAGISKTMP/.magisk/mirror/system\" ] || { echo 'no mirror\\'; exit 1; }",
        ] {
            assert_eq!(kinds_in(t), [Incompat::MagiskMirror], "stops without it: {t}");
        }
        for t in [
            "[ -d \"$MAGISKTMP/.magisk/mirror/system\" ] && { cp a b; exit 0; }",
            "[ -d \"$MAGISKTMP/.magisk/mirror/system\" ] || return",
            "if [ ! -d \"$MAGISKTMP/.magisk/mirror/system\" ]; then M=/; else exit 0; fi",
            "[ -d \"$MAGISKTMP/.magisk/mirror/system\" ] || echo \"do not exit here\"",
            "[ -d \"$MAGISKTMP/.magisk/mirror/system\" ] || log no exit",
        ] {
            assert_eq!(kinds_in(t), [], "goes on without it: {t}");
        }
        let reads = "cp -af $(magisk --path)/.magisk/mirror/system/etc/x $MODDIR/x";
        assert_eq!(kinds_in(reads), [Incompat::MagiskMirror]);
        assert_eq!(kinds_in("[ -f $MODDIR/on ] && cp $MAGISKTMP/mirror/system/etc/x /data/x"), [Incompat::MagiskMirror]);
    }

    #[test]
    fn a_variable_set_to_two_places_is_not_read_as_the_rom_one() {
        // bindhosts: the ROM path belongs to another function.
        let bindhosts = "a() {\n\ttarget_hostsfile=\"/system/etc/hosts\"\n}\nb() {\n\
                         \ttarget_hostsfile=\"/data/adb/hosts\"\n\
                         \tcat /system/etc/hosts > $target_hostsfile\n}\n";
        assert_eq!(kinds_in(bindhosts), []);
        assert_eq!(kinds_in("F=\nF=/system/etc/hosts\necho x > $F\n"), [Incompat::RomWrite], "an empty start is no other place");
    }

    #[test]
    fn a_write_onto_the_scripts_own_tmpfs_is_not_a_rom_write() {
        // AlwaysTrustUserCerts.
        let certs = "SYS_CERT_DIR=/system/etc/security/cacerts\n\
                     mount -t tmpfs tmpfs $SYS_CERT_DIR\n\
                     cp $MODDIR$SYS_CERT_DIR/* $SYS_CERT_DIR/\n";
        assert_eq!(kinds_in(certs), []);
        let late = "cp $M/x /system/etc/security/cacerts/\nmount -t tmpfs tmpfs /system/etc/security/cacerts\n";
        assert_eq!(kinds_in(late), [Incompat::RomWrite], "written before the tmpfs");
        let beside = "mount -t tmpfs tmpfs /system/etc/security\ncp $M/x /system/etc/security2/x\n";
        assert_eq!(kinds_in(beside), [Incompat::RomWrite], "another folder");
        let gone = "mount -t tmpfs tmpfs /system/etc/x\numount -l /system/etc/x\ncp $M/x /system/etc/x/\n";
        assert_eq!(kinds_in(gone), [Incompat::RomWrite], "written after the unmount");
        let other = "mount -t tmpfs tmpfs /system/etc/a\nmount -t tmpfs tmpfs /system/etc/b\n\
                     umount /system/etc/a; ls /system/etc/b\ncp $M/x /system/etc/b/\n";
        assert_eq!(kinds_in(other), [], "only the first one was unmounted");
        let both = other.replace("ls /", "umount /");
        assert_eq!(kinds_in(&both), [Incompat::RomWrite], "both were unmounted");
        for text in ["echo \"keep; umount /system/etc/b\"", "ls # ; umount /system/etc/b"] {
            assert_eq!(kinds_in(&other.replace("ls /system/etc/b", text)), [], "only text: {text}");
        }
        let again = "umount /system/etc/x; mount -t tmpfs tmpfs /system/etc/x\ncp $M/x /system/etc/x/\numount /system/etc/x\n";
        assert_eq!(kinds_in(again), [], "written while it was there");
    }

    #[test]
    fn plan_findings_never_share_an_id() {
        let f = vec![
            Finding {
                owner: None,
                level: Level::Info,
                check: "module mount left by design",
                detail: "/product/app/A.apk <- /data/adb/modules/m/a - m is a hook framework".into(),
            },
            Finding {
                owner: None,
                level: Level::Info,
                check: "module mount left by design",
                detail: "/product/app/B.apk <- /data/adb/modules/m/b - m is a hook framework".into(),
            },
            Finding {
                owner: None,
                level: Level::Info,
                check: "whiteout leaves a measurable hole",
                detail: "mod_a: 3 path(s) the engine cannot fully mask".into(),
            },
            Finding {
                owner: None,
                level: Level::Info,
                check: "whiteout leaves a measurable hole",
                detail: "mod_b: 9 path(s) the engine cannot fully mask".into(),
            },
            Finding {
                owner: None,
                level: Level::Info,
                check: "no such partition",
                detail: "7 rule(s) target /mi_ext which does not exist".into(),
            },
            Finding {
                owner: None,
                level: Level::Warn,
                check: "target claimed twice",
                detail: "/system/etc/x <- a, b".into(),
            },
            Finding {
                owner: None,
                level: Level::Warn,
                check: "target claimed twice",
                detail: "/system/etc/x <- c, d".into(),
            },
        ];
        let n = f.len();
        let checks = to_checks(f);
        assert_eq!(checks.len(), n);
        let mut ids: Vec<&str> = checks.iter().map(|c| c.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), n, "two plan checks share an id: {ids:?}");
        assert!(
            checks[0].id.starts_with("module-mount-left-by-design-product-app-a"),
            "id should carry its subject, got {}",
            checks[0].id
        );
        assert_eq!(checks[2].id, "whiteout-leaves-a-measurable-hole-mod-a");
        assert_eq!(checks[3].id, "whiteout-leaves-a-measurable-hole-mod-b");
        assert_eq!(checks[4].id, "no-such-partition-mi-ext");
        assert_eq!(checks[0].name, "module mount left by design");
        assert_eq!(checks[1].name, "module mount left by design");
    }

    #[test]
    fn a_findings_subject_is_the_head_of_its_detail() {
        let f = |d: &str| Finding { level: Level::Info, check: "c", detail: d.to_string(), owner: None };
        assert_eq!(subject_of(&f("/product/app/X.apk <- /data/adb/m")), Some("/product/app/X.apk"));
        assert_eq!(subject_of(&f("OxygenCustomizer: 4 path(s) ...")), Some("OxygenCustomizer"));
        assert_eq!(subject_of(&f("3 injected file(s) on /my_product")), Some("/my_product"));
        assert_eq!(
            subject_of(&f("9 injected file(s) on /my_stock - zygote does not preload these")),
            Some("/my_stock")
        );
        assert_eq!(subject_of(&f("12 of 16 sampled look absent to uid 10471")), None);
        assert_eq!(subject_of(&f("")), None);
    }

    #[test]
    fn redaction_covers_the_doctor_readers() {
        assert_eq!(hidden_uid_label(10422, false), "hidden uid 10422");
        let redacted = hidden_uid_label(10422, true);
        assert_eq!(redacted, "a hidden app");
        assert!(!redacted.contains("10422"), "the appid must not survive redaction");
        for uid in [10000u32, 10384, 10471, 1_010_471, 99_999] {
            assert!(
                !hidden_uid_label(uid, true).contains(&uid.to_string()),
                "uid {uid} leaked through redaction"
            );
        }
    }

    #[test]
    fn partition_of_extracts_top_level() {
        assert_eq!(partition_of(Path::new("/product/overlay/x.apk")).as_deref(), Some("product"));
        assert_eq!(partition_of(Path::new("/system/etc/y.xml")).as_deref(), Some("system"));
        assert_eq!(partition_of(Path::new("/vendor/lib/z.so")).as_deref(), Some("vendor"));
        assert_eq!(partition_of(Path::new("/")), None);
    }

    #[test]
    fn is_partition_root_only_for_bare_roots() {
        assert!(is_partition_root(Path::new("/product")));
        assert!(is_partition_root(Path::new("/system")));
        assert!(is_partition_root(Path::new("/")), "the filesystem root is one too");
        assert!(!is_partition_root(Path::new("/product/overlay")));
        assert!(!is_partition_root(Path::new("/product/overlay/x.apk")));
    }

    #[test]
    fn parse_live_still_yields_the_rows_the_checks_read() {
        let v = crate::nm::parse_list(
            "/product/x.apk -> /data/adb/modules/M/product/x.apk (public)\n\
             /system/y (whiteout)\n",
        );
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].target, PathBuf::from("/product/x.apk"));
        assert_eq!(v[0].source.as_deref(), Some(Path::new("/data/adb/modules/M/product/x.apk")));
        assert_eq!(v[0].kind, LiveKind::Inject);
        assert!(v[0].public);
        assert_eq!(v[1].kind, LiveKind::Whiteout);
        assert_eq!(v[1].source, None);
    }

    #[test]
    fn a_short_var_does_not_eat_a_longer_name_sharing_its_prefix() {
        let script = concat!(
            "F=\"/my_product/etc/extension/$CC/appfeature.country.dynamic_features.xml\"\n",
            "FI_DEX=\"$MODDIR/ForceInstall.dex\"\n",
            "FI_PKGS=\"com.android.mms\"\n",
        );
        let vars = rom_path_vars(script);
        assert!(vars.contains_key("F"), "precondition: F is a ROM path var");

        let line = r#"FI_OUT=$(CLASSPATH="$FI_DEX" app_process /system/bin ForceInstall install $FI_PKGS 2>&1)"#;
        let expanded = expand_rom_vars(line, &vars);
        assert!(expanded.contains("$FI_DEX"), "$FI_DEX must survive: {expanded}");
        assert!(expanded.contains("$FI_PKGS"), "$FI_PKGS must survive: {expanded}");
        assert_eq!(
            classify_incompat_line(&expanded),
            None,
            "app_process nice-name dir is not a ROM write"
        );

        // a real use of the short var still expands
        assert_eq!(
            expand_rom_vars("rm -f $F", &vars),
            "rm -f /my_product/etc/extension/$CC/appfeature.country.dynamic_features.xml"
        );
        assert_eq!(
            expand_rom_vars("rm -f ${F}", &vars),
            "rm -f /my_product/etc/extension/$CC/appfeature.country.dynamic_features.xml"
        );
    }

    #[test]
    fn another_writers_scoped_rule_is_not_an_extra_rule() {
        let plan: Vec<PlanEntry> = Vec::new();
        let morphe = "/data/app/~~j9==/com.google.android.youtube-Zv==/base.apk -> \
                      /data/adb/rvhc/yt.apk [SCOPE: 0-4294967295] [DENY: 10397]\n";
        let live = crate::nm::parse_list(morphe);
        assert!(live[0].scoped && live[0].uid == 0, "the shape this test is about");
        let empty = HashSet::new();
        let f = reconcile_plan_and_live(&plan, &live, Some(&empty), Some(&empty), &HashSet::new());
        assert!(f.is_empty(), "{:?}", f.iter().map(|x| x.detail.as_str()).collect::<Vec<_>>());
    }

    #[test]
    fn the_two_rows_carry_the_doctors_own_advice_as_commands() {
        let row = |name: &str, owner: Option<&str>| {
            let c = Check::new(Section::Plan, "x", name, Verdict::Warn, "e");
            match owner {
                Some(o) => c.owner(o),
                None => c,
            }
        };
        let mut c = vec![row(ZYGOTE_MAPPED, None), row(UNSERVED, Some("m")), row(UNSERVED, Some("other"))];
        attach_fixes(&mut c, &[PathBuf::from("/system/lib64/a.so")], &["m".to_string()], &[]);
        assert_eq!(c[0].fixes[0].args, ["public", "add", "/system/lib64/a.so"]);
        assert!(c[0].fixes[0].reload && !c[0].fixes[0].confirm.is_empty());
        let a: Vec<String> = c[1].fixes.iter().map(|f| f.args.join(" ")).collect();
        assert_eq!(a, ["module serve m", "module skip m"]);
        assert!(c[2].fixes.is_empty(), "no skip_mount marker, nothing to offer");
        let mut z = vec![row(ZYGOTE_MAPPED, None)];
        attach_fixes(&mut z, &[], &[], &[]);
        assert!(z[0].fixes.is_empty(), "only replaced files, which the engine keeps hidden");
    }
}
