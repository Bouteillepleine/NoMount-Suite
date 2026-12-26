
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::nm::Nm;

pub const WHITEOUT_PATH: &str = "/data/adb/nomount/whiteouts.txt";

fn parent_fs_magic(target: &Path) -> Option<i64> {
    crate::dirshape::fs_magic(target.parent().unwrap_or(Path::new("/")))
}

pub(crate) fn measurable_hole(target: &Path) -> bool {
    if parent_fs_magic(target) != Some(crate::dirshape::EROFS_MAGIC) {
        return false;
    }
    let dir = target.parent().unwrap_or(Path::new("/"));
    let size = fs::metadata(dir).map(|m| m.len()).unwrap_or(0);
    if size >= 4096 || size == 0 {
        return true;
    }
    engine_predates_erofs_dir_size()
}

/// Unreadable engine => true: an unmeasured engine must not be assumed to carry the fix.
fn engine_predates_erofs_dir_size() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| {
        crate::nm::Nm::new()
            .version()
            .map(|v| v < crate::nm::caps::EROFS_DIR_SIZE)
            .unwrap_or(true)
    })
}

enum Match {
    Exact(&'static str),
    Prefix(&'static str),
    Suffix(&'static str),
}

impl Match {
    fn hits(&self, name: &str) -> bool {
        match self {
            Match::Exact(x) => name == *x,
            Match::Prefix(x) => name.starts_with(x),
            Match::Suffix(x) => name.ends_with(x),
        }
    }
}

const PATTERNS: &[(Match, &str)] = &[
    (Match::Prefix("install-recovery"), "recovery-restore script; a classic root-check target"),
    (Match::Exact("daemonsu"), "SuperSU daemon binary"),
    (Match::Exact("supolicy"), "SuperSU sepolicy tool"),
    (Match::Exact(".installed_su_daemon"), "SuperSU install marker"),
    (Match::Prefix("magisk"), "Magisk binary or applet left on the ROM"),
    (Match::Exact("Superuser.apk"), "SuperSU manager APK on the ROM"),
    (Match::Prefix("SuperSU"), "SuperSU payload on the ROM"),
    (Match::Exact("XposedBridge.jar"), "Xposed framework jar; probed directly by RASP"),
    (Match::Prefix("app_process_xposed"), "Xposed's replacement zygote entry point"),
    (Match::Prefix("libriru"), "Riru injection library"),
    (Match::Prefix("libzygisk"), "Zygisk injection library"),
    (Match::Prefix("libxposed"), "Xposed injection library"),
    (Match::Suffix("SuperSUDaemon"), "SuperSU init.d hook"),
];

const SCAN_DIRS: &[&str] = &[
    "/system/bin", "/system/xbin", "/system/sbin", "/system/etc", "/system/etc/init",
    "/system/etc/init.d", "/system/addon.d", "/system/framework", "/system/lib",
    "/system/lib64", "/system/app", "/vendor/bin", "/vendor/etc/init",
    "/product/etc/init", "/system_ext/bin", "/system_ext/etc/init",
];

fn is_real_file(p: &Path) -> bool {
    p.is_file() && fs::File::open(p).is_ok()
}

pub fn read() -> Result<Vec<String>> {
    let raw = match fs::read_to_string(WHITEOUT_PATH) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).context("read whiteouts.txt"),
    };
    Ok(parse(&raw))
}

fn norm(p: &str) -> String {
    if !p.starts_with('/') {
        return p.to_string();
    }
    // `.` dropped too: on_my_partition reads components, which skip it, so a saved
    // `/./my_product/x` would be my_* to the CLI and not to the WebUI.
    let out: String = p.split('/').filter(|s| !s.is_empty() && *s != ".").flat_map(|s| ["/", s]).collect();
    if out.is_empty() { "/".to_string() } else { out }
}

fn parse(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in crate::statefile::list_entries(raw) {
        let e = norm(e);
        if !out.contains(&e) {
            out.push(e);
        }
    }
    out
}

fn write(entries: &[String]) -> Result<()> {
    let mut body = String::from("# NoMount whiteouts - one absolute path per line, re-applied at boot.\n");
    for e in entries {
        body.push_str(e);
        body.push('\n');
    }
    crate::statefile::write_atomic(WHITEOUT_PATH, body).context("write whiteouts.txt")
}

pub(crate) fn validate(p: &str) -> Result<()> {
    let path = Path::new(p);
    if !path.is_absolute() {
        anyhow::bail!("not an absolute path: {p}");
    }
    if path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        anyhow::bail!("refusing {p}: '..' is not allowed in a whiteout path (pass the resolved path)");
    }
    crate::mount::path_is_representable(path)
        .map_err(|why| anyhow::anyhow!("refusing {p}: {why}"))?;
    // whiteouts.txt is read with the shared list grammar, so the rest of the line would be
    // dropped at the next boot and a different, shorter path hidden instead.
    if p.contains(" #") || p.contains("\t#") {
        anyhow::bail!("refusing {p}: whiteouts.txt reads ' #' as the start of a comment");
    }
    crate::mount::can_whiteout(path).map_err(|why| anyhow::anyhow!("refusing {p}: {why}"))?;
    if let Ok(real) = fs::canonicalize(path) {
        resolved_is_allowed(path, &real).map_err(|why| anyhow::anyhow!("refusing {p}: {why}"))?;
    }
    Ok(())
}

fn resolved_is_allowed(literal: &Path, resolved: &Path) -> std::result::Result<(), String> {
    if resolved == literal {
        return Ok(());
    }
    crate::mount::can_whiteout(resolved)
        .map_err(|why| format!("it resolves to {} - {why}", resolved.display()))
}

pub fn add(target: &str, force: bool) -> Result<()> {
    hide(target, force, true)
}

/// `vfs whiteout`: the refusals `add` makes, applied live only and not saved. A reload
/// normally prunes it.
pub fn add_live(target: &str) -> Result<()> {
    hide(target, false, false)
}

fn hide(target: &str, force: bool, durable: bool) -> Result<()> {
    let _pass = crate::mount::pass_lock();
    let t = norm(target.trim());
    validate(&t)?;
    let p = Path::new(&t);
    if crate::mount::deferred_to_boot(p) {
        if !durable {
            anyhow::bail!(
                "{t} is a my_* path, which changes only at boot - `nomount whiteout add` hides \
                 it from the next boot"
            );
        }
        let mut list = read()?;
        if list.contains(&t) {
            println!("already listed: {t}");
            return Ok(());
        }
        list.push(t.clone());
        write(&list)?;
        println!("ok: {t} saved - my_* paths change only at boot, so it is hidden from the next boot");
        return Ok(());
    }
    // The same two refusals `apply` makes, for the same reasons. `add` went straight to the
    // engine and made neither, so it could replace what a module is injecting, and it could
    // hide a live mount -- the incident behind unmount_before_serving was `whiteout add
    // /system/etc/hosts` taking down an ad-blocker's bind with no record of what it was.
    let nm = Nm::new();
    let binds = crate::bind::tracked_result().context(
        "cannot read binds.list - refusing to hide, because a my_* bind the Suite serves would \
         be unmounted and hidden instead of left to the module",
    )?;
    let served = served_targets(
        &nm.list().context(
            "cannot read the engine's rule set - refusing to hide, because a path a module \
             injects would be replaced by its whiteout",
        )?,
        &binds,
    );
    if served.contains(p) {
        anyhow::bail!(
            "{t} is being served right now - hiding it would replace what that module \
             injects. Remove the rule first, or hide a different path"
        );
    }
    let mounted = crate::absorb::mounted_targets().context(
        "cannot read /proc/self/mountinfo - refusing to hide, because assuming \"nothing is \
         mounted\" hides live mounts and strands each one in mountinfo until reboot",
    )?;
    if !crate::mount::unmount_before_serving(&mounted, p) {
        anyhow::bail!(
            "{t} has a mount over it that could not be unmounted - hiding it would strand \
             that mount in every app's mountinfo until the next reboot"
        );
    }
    if measurable_hole(p) && !force {
        eprintln!(
            "nomount: note - hiding {t} leaves a measurable hole: its parent is a multi-block \
             erofs directory (or the engine predates v13), so the size and link count still \
             count this entry and the engine cannot recompute them. Applying anyway; \
             `nomount check --plan` lists every such path."
        );
    }
    if !p.exists() {
        eprintln!("nomount: note - {t} does not exist right now; recorded anyway");
    } else if !is_real_file(p) && p.is_file() {
        eprintln!(
            "nomount: warning - {t} stats but cannot be opened, so it is fabricated at the \
             syscall layer (e.g. KSU sucompat's su), not a real file. A whiteout will not \
             hide it and may interfere with whatever provides it."
        );
    }
    if !durable {
        nm.whiteout(p)?;
        println!("ok: {t} hidden live, not saved (a reload normally drops it)");
        return Ok(());
    }
    let mut list = read()?;
    // Listed is not applied: after `vfs clear --force` or a failed boot apply, a retry has
    // to reach the engine, or it exits 0 with the path still visible.
    let listed = list.contains(&t);
    if !listed {
        list.push(t.clone());
        write(&list)?;
    }
    match nm.whiteout(Path::new(&t)) {
        Ok(()) if listed => {
            println!("ok: {t} already listed; applied");
            Ok(())
        }
        Ok(()) => {
            println!("ok: {t} hidden (persists across reboots)");
            Ok(())
        }
        Err(e) if listed => Err(e.context(format!(
            "{t} is listed, but applying it FAILED"
        ))),
        Err(e) => Err(e.context(format!(
            "saved {t} to the durable list, but applying it now FAILED - it applies at the \
             next reboot"
        ))),
    }
}

pub fn remove(target: &str) -> Result<()> {
    let _pass = crate::mount::pass_lock();
    remove_locked(target)
}

pub(crate) fn forget_locked(target: &str) -> Result<bool> {
    let t = norm(target.trim());
    let mut list = read()?;
    let before = list.len();
    list.retain(|x| *x != t);
    if list.len() == before {
        return Ok(false);
    }
    write(&list)?;
    Ok(true)
}

/// Put a path back into whiteouts.txt without touching the engine. The inverse of
/// `forget_locked`.
///
/// For a caller that removed the durable entry in order to take the hide over and then
/// failed to install its own: absorb's `take_over_empty_dir` commits the removal first, so
/// a failed replacement used to leave the path on NEITHER list - not hidden now, and not
/// hidden on any later boot either.
pub(crate) fn relist_locked(target: &str) -> Result<bool> {
    let t = norm(target.trim());
    let mut list = read()?;
    if list.contains(&t) {
        return Ok(false);
    }
    list.push(t);
    write(&list)?;
    Ok(true)
}

pub(crate) fn remove_locked(target: &str) -> Result<()> {
    let normalised = norm(target.trim());
    let t = normalised.as_str();
    let mut list = read()?;
    let before = list.len();
    list.retain(|x| x != t);
    if list.len() == before {
        // An earlier remove may have dropped the entry and then failed to un-hide it.
        let live = live_rules()?;
        let here: Vec<&crate::nm::LiveRule> =
            live.iter().filter(|r| r.target == Path::new(t)).collect();
        if crate::mount::deferred_to_boot(Path::new(t))
            || !matches!(unhide(&here, || whiteout_claim(t)), Unhide::Del)
        {
            println!("not listed: {t}");
            return Ok(());
        }
    } else {
        write(&list)?;
    }
    if crate::mount::deferred_to_boot(Path::new(t)) {
        println!("ok: {t} removed - my_* paths change only at boot, so it stays hidden until the next boot");
        return Ok(());
    }
    let failed = |e: anyhow::Error| {
        e.context(format!(
            "removed {t} from the durable list, but un-hiding it now FAILED - it stays \
             hidden until the next reboot"
        ))
    };
    let rules = live_rules().map_err(failed)?;
    let here: Vec<&crate::nm::LiveRule> =
        rules.iter().filter(|r| r.target == Path::new(t)).collect();
    match unhide(&here, || whiteout_claim(t)) {
        Unhide::Nothing => println!("ok: {t} removed (the engine was not hiding it)"),
        Unhide::Yield => println!(
            "ok: {t} removed - a module serves that path, and its rule there is left alone"
        ),
        Unhide::Claimed(by) => println!("ok: {t} removed - it stays hidden by {by}"),
        Unhide::Unknown => println!(
            "ok: {t} removed - whether a module hides it too could not be read, so it stays \
             hidden until `nomount reload`"
        ),
        Unhide::Del => {
            Nm::new().del(Path::new(t)).map_err(failed)?;
            println!("ok: {t} no longer hidden");
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Unhide {
    Nothing,
    /// The live rule is an injection that won over this entry.
    Yield,
    Claimed(String),
    Unknown,
    Del,
}

/// What `whiteout remove` may do to the engine at its path. `nm del` takes whatever
/// unscoped rule is there, so deleting blind took a module's injection that had won over
/// the entry, or a module's own whiteout of the same path.
fn unhide(
    here: &[&crate::nm::LiveRule],
    claim: impl FnOnce() -> Result<Option<String>>,
) -> Unhide {
    use crate::nm::LiveKind;
    if here.iter().any(|r| r.kind == LiveKind::Inject) {
        return Unhide::Yield;
    }
    let whiteouts: Vec<&&crate::nm::LiveRule> =
        here.iter().filter(|r| r.kind == LiveKind::Whiteout).collect();
    if whiteouts.is_empty() {
        return Unhide::Nothing;
    }
    if whiteouts.iter().all(|r| r.scoped || r.uid != 0) {
        return Unhide::Claimed("another writer's scoped rule".into());
    }
    match claim() {
        Ok(Some(by)) => Unhide::Claimed(by),
        Ok(None) => Unhide::Del,
        Err(_) => Unhide::Unknown,
    }
}

/// Who else hides this path: a module's planned whiteout, or absorb's takeover of a module
/// tmpfs there.
fn whiteout_claim(t: &str) -> Result<Option<String>> {
    if crate::absorb::read_absorbed_tmpfs_targets()?.contains(Path::new(t)) {
        return Ok(Some("absorb, in place of a module's tmpfs".into()));
    }
    let (plan, _, _) = crate::mount::collect_plan()?;
    Ok(plan
        .iter()
        .find(|e| e.target == Path::new(t) && e.kind == crate::mount::PlanKind::Whiteout)
        .map(|e| format!("module {}", e.module)))
}

fn live_rules() -> Result<Vec<crate::nm::LiveRule>> {
    Ok(crate::nm::parse_list(&Nm::new().list().context(
        "cannot read the engine's rule set, so nothing can be said about which entries are applied",
    )?))
}

pub fn list() -> Result<()> {
    let entries = read()?;
    if entries.is_empty() {
        println!("no whiteouts configured");
        return Ok(());
    }
    // The durable half is readable without the engine, and a kernel with no
    // CONFIG_NOMOUNT is exactly when someone needs to see - and clear - this list.
    let (rules, engine_up) = match live_rules() {
        Ok(r) => (r, true),
        Err(_) => (Vec::new(), false),
    };
    let of_kind = |k: crate::nm::LiveKind| -> std::collections::HashSet<String> {
        rules
            .iter()
            .filter(|r| r.kind == k)
            .map(|r| r.target.to_string_lossy().into_owned())
            .collect()
    };
    let live = of_kind(crate::nm::LiveKind::Whiteout);
    let served: std::collections::HashSet<String> = rules
        .iter()
        .filter(|r| yields_to(r))
        .map(|r| r.target.to_string_lossy().into_owned())
        .collect();
    for e in &entries {
        let applied = live.contains(e);
        let present = Path::new(e).exists();
        if let Err(why) = validate(e) {
            println!("{e}\trefused - {}", refusal(&why));
            continue;
        }
        let state = if !engine_up {
            "not applied - the engine did not answer"
        } else if served.contains(e) {
            "yields to the module serving it"
        } else {
            match (applied, present) {
                (true, false) => "hidden",
                (true, true) => "applied, but still visible - the engine is not serving it",
                (false, false) => "not applied (and no such path on this ROM)",
                (false, true) if crate::mount::deferred_to_boot(Path::new(e)) => {
                    "not applied - my_* paths change at the next boot"
                }
                (false, true) => "not applied - run `nomount whiteout apply`",
            }
        };
        println!("{e}\t{state}");
    }
    Ok(())
}

/// A live rule a hide yields to: a uid-0 injection. One scoped to a single app does not
/// collide with a uid-0 hide. `list` asks the same, so it reports only the yields apply makes.
fn yields_to(r: &crate::nm::LiveRule) -> bool {
    r.kind == crate::nm::LiveKind::Inject && r.uid == 0
}

fn served_targets(list: &str, binds: &[(PathBuf, PathBuf)]) -> std::collections::HashSet<PathBuf> {
    crate::nm::parse_list(list)
        .into_iter()
        .filter(yields_to)
        .map(|r| r.target)
        .chain(binds.iter().map(|(t, _)| t.clone()))
        .collect()
}

/// The reason a stored entry is refused, without the "refusing <path>: " lead.
fn refusal(why: &anyhow::Error) -> String {
    let w = format!("{why:#}");
    match w.split_once(": ") {
        Some((lead, rest)) if lead.starts_with("refusing ") => rest.to_string(),
        _ => w,
    }
}

pub fn apply(early: bool) -> Result<()> {
    let _pass = crate::mount::pass_lock();
    let nm = Nm::new();
    let entries = read()?;
    if entries.is_empty() {
        println!("nomount whiteout: applied 0, failed 0");
        return Ok(());
    }
    let binds = crate::bind::tracked_result().context(
        "cannot read binds.list - refusing to hide, because a my_* bind the Suite serves would \
         be unmounted and hidden instead of left to the module",
    )?;
    let live_txt = nm.list().context(
        "cannot read the engine's rule set - refusing to hide, because a path a module \
         injects would be replaced by its whiteout",
    )?;
    let served = served_targets(&live_txt, &binds);
    let live: std::collections::HashSet<PathBuf> = crate::nm::parse_list(&live_txt)
        .into_iter()
        .filter(|r| r.kind == crate::nm::LiveKind::Whiteout && r.uid == 0)
        .map(|r| r.target)
        .collect();
    let mounted = crate::absorb::mounted_targets().context(
        "cannot read /proc/self/mountinfo - refusing to hide, because assuming \"nothing is \
         mounted\" hides live mounts and strands each one in mountinfo until reboot",
    )?;
    let (mut ok, mut failed, mut yielded) = (0u32, 0u32, 0u32);
    let (mut deferred, mut refused) = (0u32, 0u32);
    for e in entries {
        if let Err(why) = validate(&e) {
            eprintln!("nomount: not hiding {e} - {}", refusal(&why));
            refused += 1;
            continue;
        }
        if served.contains(Path::new(&e)) {
            yielded += 1;
            continue;
        }
        if !early && crate::mount::deferred_to_boot(Path::new(&e)) {
            if live.contains(Path::new(&e)) {
                ok += 1;
            } else {
                deferred += 1;
            }
            continue;
        }
        if !crate::mount::unmount_before_serving(&mounted, Path::new(&e)) {
            failed += 1;
            continue;
        }
        if measurable_hole(Path::new(&e)) {
            eprintln!(
                "nomount: warning - {e} leaves a measurable hole; the whiteout is detectable \
                 from its directory's size and link count"
            );
        }
        match nm.whiteout(Path::new(&e)) {
            Ok(()) => ok += 1,
            Err(err) => {
                failed += 1;
                eprintln!("nomount: whiteout refused for {e}: {err:#}");
            }
        }
    }
    let mut line = format!("nomount whiteout: applied {ok}, failed {failed}");
    if yielded > 0 {
        line += &format!(", {yielded} left to the module serving the same path");
    }
    if deferred > 0 {
        line += &format!(", {deferred} my_* left to the next boot");
    }
    if refused > 0 {
        line += &format!(", {refused} refused by the safety check");
    }
    println!("{line}");
    if failed > 0 {
        anyhow::bail!("{failed} of {} whiteout(s) could not be applied (applied {ok})", ok + failed);
    }
    Ok(())
}

fn injected_targets() -> Result<std::collections::HashSet<String>> {
    Ok(live_rules()?
        .into_iter()
        .filter(|r| r.kind == crate::nm::LiveKind::Inject)
        .map(|r| r.target.to_string_lossy().into_owned())
        .collect())
}

/// `None` means the probe could not be run at all, which is NOT the same as the app
/// being unable to see the path. Folding the two together made the visibility filter
/// suppress nothing while reporting nothing, on the one device where it mattered.
fn app_can_see_probe(path: &str) -> Option<bool> {
    let quoted = format!("'{}'", path.replace('\'', "'\\''"));
    // absolute, like manager.rs and absorb.rs: this runs as root, so resolving `su`
    // through the inherited PATH is the wrong habit even where PATH is not writable
    // `ls` absolute and PATH explicit for the same reason as health.rs: with an empty
    // caller environment ksud's `su` leaves the child only /data/adb/ksu/bin on PATH, and
    // a bare `ls` exits 127 - which this would have read as "the app cannot see it".
    let mut cmd = std::process::Command::new("/system/bin/su");
    cmd.env("PATH", "/system/bin:/system/xbin:/vendor/bin")
        .args(["9999", "-c", &format!("/system/bin/ls -d {quoted}")]);
    // Bounded. `su` here is the manager's own binary and can block on a superuser prompt
    // or a wedged ksud, and this runs once per pattern-matched candidate from scan() --
    // so `nomount whiteout suggest` from the WebUI simply never came back. A probe that
    // cannot answer in ten seconds is not going to.
    let out = crate::nm::Nm::run_within(cmd, std::time::Duration::from_secs(10), "su 9999 ls")
        .ok()?;
    Some(out.status.success() && !String::from_utf8_lossy(&out.stdout).trim().is_empty())
}

fn app_can_see_raw(path: &str) -> bool {
    app_can_see_probe(path).unwrap_or(true)
}

fn probe_works() -> bool {
    static P: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *P.get_or_init(|| app_can_see_probe("/system/bin/sh").unwrap_or(false))
}

pub struct Candidate {
    pub path: String,
    pub why: &'static str,
    pub hole: bool,
}

pub fn scan() -> Result<(Vec<Candidate>, usize, usize)> {
    let have = read().unwrap_or_default();
    let injected = injected_targets()?;
    let can_probe = probe_works();
    let (mut out, mut invisible, mut ours) = (Vec::new(), 0usize, 0usize);

    let mut queue: Vec<(PathBuf, u8)> =
        SCAN_DIRS.iter().map(|d| (PathBuf::from(d), 0u8)).collect();
    let mut seen = 0usize;
    while let Some((dir, depth)) = queue.pop() {
        seen += 1;
        if seen > 4096 {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            let path = e.path();
            if depth < 1 && e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                queue.push((path.clone(), depth + 1));
            }
            let Some((_, why)) = PATTERNS.iter().find(|(m, _)| m.hits(&name)) else { continue };
            let ps = path.to_string_lossy().into_owned();

            if !is_real_file(&path) {
                continue;
            }
            if have.contains(&ps) || validate(&ps).is_err() {
                continue;
            }
            if injected.contains(&ps) {
                ours += 1;
                continue;
            }
            if can_probe && !app_can_see_raw(&ps) {
                invisible += 1;
                continue;
            }
            out.push(Candidate { path: ps, why, hole: measurable_hole(&path) });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((out, invisible, ours))
}

pub fn suggest() -> Result<()> {
    let (found, invisible, ours) = scan()?;
    for c in &found {
        let note = if c.hole { " (hiding it leaves a measurable hole in the parent)" } else { "" };
        println!("{}\t{}{note}", c.path, c.why);
    }
    if found.is_empty() {
        println!(
            "nothing to suggest: no root-setup leftovers on any ROM partition here. On a \
             mountless setup that is the expected result -- nothing is written to /system, so \
             there is nothing on it to hide."
        );
    } else {
        println!("\n{} candidate(s); add with: nomount whiteout add <path>", found.len());
    }
    if !probe_works() {
        println!(
            "(visibility filter unavailable: `su 9999` did not answer for /system/bin/sh, so \
             nothing was skipped on the ground that no ordinary app can see it)"
        );
    } else if invisible > 0 {
        println!(
            "({invisible} match(es) skipped: no ordinary app can see them, so hiding them \
             would be a no-op)"
        );
    }
    if ours > 0 {
        println!("({ours} match(es) skipped: NoMount is serving them - they are module content)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_entry_reads_as_the_reason_alone() {
        let e = validate("/system/framework/framework.jar").expect_err("a classpath jar");
        let r = refusal(&e);
        assert!(r.starts_with("a framework file zygote"), "{r}");
        assert!(!r.contains("refusing"), "{r}");
    }

    #[test]
    fn apply_leaves_a_path_to_the_injection_or_bind_serving_it() {
        let list = "/product/overlay/Foo.apk -> /data/adb/modules/m/product/overlay/Foo.apk (public)\n\
                    /system/etc/gone (whiteout)\n\
                    /system/etc/x -> /data/adb/modules/m/system/etc/x [UID: 10123]\n\
                    /system/etc/vd (virtual dir)\n";
        let binds = vec![(
            PathBuf::from("/my_product/app/Foo/Foo.apk"),
            PathBuf::from("/data/adb/modules/m/my_product/app/Foo/Foo.apk"),
        )];
        let served = served_targets(list, &binds);
        assert!(served.contains(Path::new("/product/overlay/Foo.apk")), "inject wins, as in mount and reload");
        assert!(served.contains(Path::new("/my_product/app/Foo/Foo.apk")), "a my_* bind wins too");
        assert!(!served.contains(Path::new("/system/etc/gone")), "a live whiteout is not a server");
        assert!(!served.contains(Path::new("/system/etc/x")), "a per-uid rule does not collide with a uid-0 hide");
        assert!(!served.contains(Path::new("/system/etc/vd")));
    }

    #[test]
    fn parse_strips_comments_blanks_and_dedups() {
        let raw = "# hdr\n\n/system/bin/x\n  /system/bin/y  \n/system/bin/x\n";
        assert_eq!(parse(raw), vec!["/system/bin/x".to_string(), "/system/bin/y".to_string()]);
    }

    #[test]
    fn patterns_are_anchored_and_miss_stock_binaries() {
        for stock in ["cksum", "debuggerd", "sh", "linker64", "app_process64", "toybox"] {
            assert!(
                !PATTERNS.iter().any(|(m, _)| m.hits(stock)),
                "{stock} is a stock binary and must never be proposed"
            );
        }
        for tell in [
            "install-recovery.sh", "install-recovery_oplus.sh", "daemonsu", "magiskinit",
            "XposedBridge.jar", "libriru.so", "99SuperSUDaemon",
        ] {
            assert!(PATTERNS.iter().any(|(m, _)| m.hits(tell)), "{tell} must be found");
        }
    }

    #[test]
    fn rejects_partition_roots_and_relative_and_data() {
        assert!(validate("/product").is_err(), "partition root must be refused");
        assert!(validate("/").is_err());
        assert!(validate("system/bin/x").is_err(), "relative must be refused");
        assert!(validate("/data/adb/x").is_err(), "/data is not a ROM path");
        assert!(validate("/system/bin/install-recovery.sh").is_ok());
    }

    #[test]
    fn refuses_every_root_the_module_plan_refuses() {
        for p in [
            "/apex/com.android.art/bin/dex2oat",
            "/apex/com.android.runtime/bin/dex2oat",
            "/proc/self/maps",
            "/sys/kernel/notes",
            "/dev/binder",
            "/mnt/vendor/persist/x",
            "/storage/emulated/0/x",
            "/data/adb/modules/x/y",
            "/d/tracing/x",
        ] {
            assert!(validate(p).is_err(), "{p} must be refused");
            assert!(
                crate::mount::can_whiteout(Path::new(p)).is_err(),
                "{p}: the two predicates must agree"
            );
        }
        for p in [
            "/system/bin/install-recovery.sh",
            "/product/app/AIMemory",
            "/my_stock/app/OplusOperationManual",
            "/vendor/etc/foo.conf",
        ] {
            assert!(validate(p).is_ok(), "{p} must be allowed");
            assert!(crate::mount::can_whiteout(Path::new(p)).is_ok(), "{p}");
        }
    }

    #[test]
    fn a_file_inside_a_boot_critical_directory_is_refused_not_just_the_directory() {
        // The directory arm matched exactly two components, so each of these was accepted,
        // written to whiteouts.txt and re-applied every boot: three failed boots, then the
        // guard parks the Suite and recovery is the only way back.
        for p in [
            "/system/lib64/libc.so",
            "/system/lib/libdl.so",
            "/system/apex/com.android.runtime/apex_manifest.pb",
            "/vendor/lib64/hw/anything.so",
            "/system_ext/lib64/libx.so",
            "/system/etc/ld.config.txt",
            "/system/etc/ld.config.arm64.txt",
        ] {
            assert!(validate(p).is_err(), "{p} must be refused");
            assert!(
                crate::mount::can_whiteout(Path::new(p)).is_err(),
                "{p}: the two predicates must agree"
            );
        }
        // ...while the directories these sit beside stay whiteoutable, which is the
        // whole point of the mechanism.
        for p in [
            "/system/etc/hosts",
            "/system/etc/init/some-module.rc",
            "/vendor/etc/foo.conf",
            "/system/bin/install-recovery.sh",
        ] {
            assert!(crate::mount::can_whiteout(Path::new(p)).is_ok(), "{p} must stay allowed");
        }
    }

    #[test]
    fn a_symlink_that_resolves_to_a_partition_root_is_refused() {
        for (lit, real) in [
            ("/system/vendor", "/vendor"),
            ("/system/product", "/product"),
            ("/system/system_ext", "/system_ext"),
        ] {
            let e = resolved_is_allowed(Path::new(lit), Path::new(real))
                .expect_err("a link onto a partition root must be refused");
            assert!(e.contains(real), "the message must name where it lands: {e}");
        }
        assert!(resolved_is_allowed(
            Path::new("/system/etc/hosts"),
            Path::new("/product/etc/hosts")
        )
        .is_ok());
        assert!(
            resolved_is_allowed(Path::new("/product/app/Foo"), Path::new("/product/app/Foo"))
                .is_ok()
        );
        assert!(crate::mount::can_whiteout_with(Path::new("/system/vendor"), &|_| true).is_ok());
        assert!(crate::mount::can_whiteout_with(Path::new("/system/vendor"), &|_| false).is_err());
        assert!(crate::mount::can_whiteout(Path::new("/vendor")).is_err());
    }

    #[test]
    fn a_path_the_list_would_read_back_shorter_is_refused() {
        let p = "/system/media/audio/ringtones/Tone #2.ogg";
        let e = validate(p).expect_err("the list would hide /system/media/audio/ringtones/Tone");
        assert!(e.to_string().contains("comment"), "{e}");
        assert_eq!(parse(&format!("{p}\n")), ["/system/media/audio/ringtones/Tone"]);
        assert!(validate("/system/media/audio/ringtones/Tone#2.ogg").is_ok());
    }

    #[test]
    fn rejects_dotdot_escapes_to_a_partition_root() {
        for p in [
            "/system/../product",
            "/product/app/../..",
            "/system/bin/../../vendor",
            "/product/./..",
        ] {
            assert!(validate(p).is_err(), "{p} resolves to a partition root and must be refused");
        }
        assert!(validate("/system/bin/../lib/x.so").is_err(), "any .. must be refused");
        assert!(validate("/product/overlay/Foo.apk").is_ok());
        assert!(validate("/system/bin/install-recovery.sh").is_ok());
    }

    #[test]
    fn a_whiteout_target_the_wire_format_cannot_carry_is_refused() {
        for bad in [
            "/system/etc/A\n/data/app/~~a==/com.bank-1==/base.apk",
            "/system/etc/A\r/x",
            "/system/etc/A\tB",
            "/system/etc/A -> /data/adb/modules/evil/p",
            "/system/etc/A [UID: 10123]",
            "/system/etc/A (whiteout)",
            "/system/etc/A (public)",
            "/system/etc/A (virtual dir)",
        ] {
            assert!(validate(bad).is_err(), "{bad:?} must be refused");
            assert!(
                crate::mount::path_is_representable(Path::new(bad)).is_err(),
                "{bad:?}: the two gates must agree"
            );
        }
        assert!(validate("/system/etc/A (whiteout) B/c.conf").is_ok());
        assert!(validate("/system/etc/A [UID] B").is_ok());
    }

    #[test]
    fn norm_mirrors_the_engines_vpath_normalisation() {
        assert_eq!(norm("/product/app/AIMemory/"), "/product/app/AIMemory");
        assert_eq!(norm("/product/app/AIMemory//"), "/product/app/AIMemory");
        assert_eq!(norm("/product//app///AIMemory/"), "/product/app/AIMemory");
        assert_eq!(norm("//"), "/", "the root survives as itself");
        assert_eq!(norm("/"), "/");
        assert_eq!(norm(""), "");
        assert_eq!(norm("/product/app/Foo (2)/x.apk"), "/product/app/Foo (2)/x.apk");
        assert_eq!(norm("/./my_product//etc/./x.xml/."), "/my_product/etc/x.xml");
        assert_eq!(norm("/system/etc/.x/..."), "/system/etc/.x/...");
        assert!(crate::mount::deferred_to_boot(Path::new(&norm("/./my_product/etc/x.xml"))));
    }

    #[test]
    fn parse_normalises_and_collapses_the_two_spellings() {
        let raw = "/product/app/Foo/\n/product/app/Foo\n/system//bin//x\n";
        assert_eq!(
            parse(raw),
            vec!["/product/app/Foo".to_string(), "/system/bin/x".to_string()]
        );
    }

    #[test]
    fn remove_deletes_only_a_whiteout_nobody_else_claims() {
        let rules = |l: &str| crate::nm::parse_list(l);
        let never = || -> Result<Option<String>> { panic!("no claim lookup for this case") };
        let inject = rules("/system/etc/hosts -> /data/adb/modules/adblock/system/etc/hosts\n");
        assert_eq!(unhide(&inject.iter().collect::<Vec<_>>(), never), Unhide::Yield);
        assert_eq!(unhide(&[], never), Unhide::Nothing);
        let wo = rules("/system/app/Foo (whiteout)\n");
        let wo: Vec<_> = wo.iter().collect();
        assert_eq!(unhide(&wo, || Ok(None)), Unhide::Del);
        assert_eq!(unhide(&wo, || Ok(Some("module X".into()))), Unhide::Claimed("module X".into()));
        assert_eq!(unhide(&wo, || Err(anyhow::anyhow!("unreadable"))), Unhide::Unknown);
        let scoped = rules("/system/app/Foo (whiteout) [UID: 10123]\n");
        assert!(matches!(unhide(&scoped.iter().collect::<Vec<_>>(), never), Unhide::Claimed(_)));
    }
}
