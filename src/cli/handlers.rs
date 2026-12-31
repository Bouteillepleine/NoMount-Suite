use crate::json::J;
use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Context, Result};

use super::{UidAction, VfsAction};
use crate::blocklist::{self, appid, Resolved};
use crate::nm::Nm;

fn unblock_message(target: &str, uid: Option<u32>, existed: bool, unhid: bool) -> String {
    match (uid, existed, unhid) {
        (Some(uid), true, true) => format!("ok: {target} (uid {uid}) unhidden"),
        (Some(_), true, false) => {
            format!("ok: {target} removed from the hide list - it was not being hidden")
        }
        (Some(uid), false, true) => format!(
            "ok: {target} (uid {uid}) unhidden - it was not in the hide list, so nothing was saved"
        ),
        (Some(_), false, false) => {
            format!("ok: {target} was not hidden, and was not in the hide list")
        }
        (None, true, true) => format!(
            "ok: {target} removed from the hide list, and its last known uid unhidden - it is \
             not installed now"
        ),
        (None, true, false) => format!("ok: {target} removed from the hide list (not installed)"),
        (None, false, true) => {
            format!("ok: {target} unhidden - not installed, and it was not in the hide list")
        }
        (None, false, false) => {
            format!("ok: {target} is not installed, and was not in the hide list")
        }
    }
}

fn covered_message(target: &str, uid: u32, existed: bool, other: &str) -> String {
    let did = if existed { "removed from the hide list" } else { "was not in the hide list" };
    format!("ok: {target} {did} - uid {uid} stays hidden, because {other} still covers it")
}

fn glob_absent_message(target: &str) -> String {
    format!("ok: {target} was not in the hide list")
}

fn glob_unchecked_message(target: &str) -> String {
    format!("ok: {target} removed - whether its apps are still hidden could not be checked")
}

/// What became of the apps a removed glob matched. `cover` names what still hides an appid.
fn glob_unblock_message(
    target: &str,
    ours: &[(String, u32)],
    live: &[u32],
    cover: impl Fn(u32) -> Option<String>,
) -> String {
    let n = ours.len();
    if n == 0 {
        return format!("ok: {target} removed - it matched no installed app");
    }
    let mut kept: Vec<(&str, Option<String>)> = ours
        .iter()
        .filter(|(_, u)| live.iter().any(|l| appid(*l) == appid(*u)))
        .map(|(p, u)| (p.as_str(), cover(appid(*u))))
        .collect();
    kept.sort();
    let gone = n - kept.len();
    match kept.as_slice() {
        [] => format!("ok: {target} removed - its {n} app(s) un-hidden"),
        [(p, Some(by))] => format!(
            "ok: {target} removed - {gone} of its {n} app(s) un-hidden; {p} stays hidden, \
             because {by} still covers it"
        ),
        [(p, None)] => format!(
            "ok: {target} removed - {gone} of its {n} app(s) un-hidden; {p} stays hidden: \
             it could not be un-hidden"
        ),
        _ => {
            let mut shown: Vec<String> = kept
                .iter()
                .take(4)
                .map(|(p, by)| match by {
                    Some(by) => format!("{p} ({by})"),
                    None => format!("{p} (could not be un-hidden)"),
                })
                .collect();
            if kept.len() > shown.len() {
                shown.push("...".to_string());
            }
            format!(
                "ok: {target} removed - {gone} of its {n} app(s) un-hidden; {} stay hidden: {}",
                kept.len(),
                shown.join(", ")
            )
        }
    }
}

fn still_covered_by(entries: &[String], installed: &[(String, u32)], id: u32) -> Option<String> {
    // Some(reason) means "keep this one hidden". If we cannot tell whether the DenyList is
    // followed, keeping it is the safe answer -- the alternative is un-hiding on a guess.
    if blocklist::follow_ksu_denylist().unwrap_or(true)
        && blocklist::ksu_umounts_app(id).unwrap_or_else(|| {
            // No answer: what the DenyList covered when it was last read still counts.
            blocklist::cache_read()
                .iter()
                .any(|(k, v)| appid(*v) == id && blocklist::ksu_pkg(k).is_some())
        })
    {
        return Some("the KernelSU DenyList".to_string());
    }
    entries
        .iter()
        .find(|e| {
            let glob = blocklist::is_pattern(e);
            blocklist::expand(e, installed)
                .map(|hits| {
                    hits.iter().any(|(_, u)| {
                        appid(*u) == id && !(glob && *u < blocklist::FIRST_APP_APPID)
                    })
                })
                .unwrap_or(false)
        })
        .cloned()
}

fn pass_guard() -> Option<crate::mount::PassLock> {
    crate::mount::pass_lock()
}

pub fn handle_vfs(action: VfsAction) -> Result<()> {
    let nm = Nm::new();
    match action {
        VfsAction::Add { virtual_path, real_path, uid_excluded } => {
            let virt = Path::new(&virtual_path);
            let real = Path::new(&real_path);
            // is_partition_root counts the components as typed; nm does not normalise and
            // the engine kern_path()s it, so `/product/../product` would walk past the
            // guard and install the bare-partition-root rule that aborts forkSystemServer.
            if !virt.is_absolute()
                || virt
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                anyhow::bail!(
                    "refusing {}: pass an absolute path with no '..' - this guard and the \
                     engine resolve a path differently, so only a resolved one is safe.",
                    virt.display()
                );
            }
            if crate::mount::is_partition_root(virt) {
                anyhow::bail!(
                    "refusing {}: a rule on a bare partition root masks every stock entry \
                     under it, which aborts forkSystemServer. Name a file inside it.",
                    virt.display()
                );
            }
            if let Some(why) = crate::mount::inject_refusal(virt) {
                anyhow::bail!("refusing {}: {why}", virt.display());
            }
            for (side, p) in [("target", virt), ("source", real)] {
                if let Err(why) = crate::mount::path_is_representable(p) {
                    anyhow::bail!("refusing {} {}: {why}", side, p.display());
                }
            }
            // The same door the planner and absorb apply: a relative source resolves against
            // nm's cwd, and one in shared storage or under /data outside /data/adb is bytes
            // any app or the shell can rewrite while they are served at a ROM path.
            if !real.is_absolute() {
                anyhow::bail!("refusing source {}: pass an absolute path", real.display());
            }
            if let Some(why) = crate::mount::absorb_refusal(real) {
                anyhow::bail!("refusing source {}: {why}", real.display());
            }
            if crate::mount::source_is_untrusted(real) {
                anyhow::bail!(
                    "refusing source {}: it lives where a non-root process can rewrite the bytes \
                     served at {}",
                    real.display(),
                    virt.display()
                );
            }
            if real.is_dir() {
                anyhow::bail!(
                    "{} is a directory. A directory rule hides every stock entry under its \
                     target, and its children report the source filesystem's block counts, \
                     which a single stat separates from stock. Add the files individually \
                     instead.",
                    real.display()
                );
            }
            // Resolved before the lock is taken: it reads packages.list, and the lock is
            // meant to be held across the engine write, not across the resolving.
            let deny = match &uid_excluded {
                None => None,
                Some(spec) => Some(crate::blocklist::resolve_appid_list(spec)?),
            };
            // Every other verb that mutates live rules takes the pass lock -- `vfs clear`,
            // all seven uid verbs, whiteout add/remove/apply, absorb, mount and reload.
            // These three did not, so one landing inside a reconcile pass could be pruned
            // as drift, or wiped by its `nm clear`, while this still printed ok.
            let _pass = pass_guard();
            if crate::mount::is_ca_cert_path(virt)
                && std::fs::symlink_metadata(virt).is_ok()
                && !crate::mount::is_served(virt, &nm.list()?)
            {
                anyhow::bail!(
                    "refusing {}: the phone has this certificate already. If yours is another \
                     one with the same hash, use the next free number at the end.",
                    virt.display()
                );
            }
            match deny {
                None => nm.add(Path::new(&virtual_path), real)?,
                Some(deny) => nm.add_scoped(Path::new(&virtual_path), real, &deny)?,
            }
            println!("ok");
        }
        VfsAction::Del { virtual_path } => {
            let _pass = pass_guard();
            nm.del_any(Path::new(&virtual_path))?;
            println!("ok");
        }
        VfsAction::Whiteout { path } => crate::whiteout::add_live(&path)?,
        VfsAction::Clear { force } => {
            let _pass = pass_guard();
            let live = if force { Vec::new() } else { crate::nm::parse_list(&nm.list()?) };
            let (kept, drop) = clear_split(&live);
            if kept == 0 {
                nm.clear()?;
            } else {
                for r in &drop {
                    let _ = nm.del_rule(r);
                }
                // Judged by what is left, not by each delete: an emptied synthetic parent
                // goes with its last child, and its own delete would then fail.
                let left = crate::nm::parse_list(&nm.list()?)
                    .iter()
                    .filter(|r| !crate::mount::deferred_to_boot(&r.target))
                    .count();
                if left > 0 {
                    bail!("{left} rule(s) outside my_* could not be dropped");
                }
            }
            let re = reapply_blocklist(&nm, false);
            let kept_note = if kept > 0 {
                format!(", kept {kept} my_* rule(s) until the next boot")
            } else {
                String::new()
            };
            if re.hidden > 0 || re.failed > 0 {
                println!("ok (re-hid {} app(s){}{kept_note})", re.hidden, re.fail_note());
            } else if kept > 0 {
                println!("ok ({})", kept_note.trim_start_matches(", "));
            } else {
                println!("ok");
            }
            if re.failed > 0 {
                bail!(
                    "{} hide-list entr(ies) could not be re-applied after the clear - those apps are not hidden",
                    re.failed
                );
            }
        }
        VfsAction::List => {
            let list = nm.list_retry()?;
            if !list.trim().is_empty() {
                print!("{list}");
            }
        }
    }
    Ok(())
}

/// What `vfs clear` keeps (my_* rules, boot-only) and drops, children before parents.
fn clear_split(live: &[crate::nm::LiveRule]) -> (usize, Vec<&crate::nm::LiveRule>) {
    let mut kept: Vec<&Path> =
        live.iter().map(|r| r.target.as_path()).filter(|t| crate::mount::deferred_to_boot(t)).collect();
    kept.sort();
    kept.dedup();
    let mut drop: Vec<&crate::nm::LiveRule> = live
        .iter()
        .filter(|r| !crate::mount::deferred_to_boot(&r.target) && r.kind != crate::nm::LiveKind::VirtualDir)
        .collect();
    drop.sort_by_key(|r| (std::cmp::Reverse(r.target.components().count()), r.target.clone()));
    (kept.len(), drop)
}

pub struct ApplyReport {
    pub hidden: u32,
    pub skipped: u32,
    pub failed: u32,
    pub retired: u32,
    pub not_installed: u32,
    /// The engine would not take the isolated-pool mode `uidhide.conf` asks for. Counted
    /// apart from `failed`, which means "a hide-list entry could not be applied": folding
    /// the two made a kernel without the knob report hide-list failures that had not
    /// happened, exit non-zero on every boot, and permanently block the mirror rewrite at
    /// the end of this function -- which has nothing to do with the knob.
    pub knob_refused: bool,
}

impl ApplyReport {
    pub fn fail_note(&self) -> String {
        if self.failed > 0 { format!(", {} failed", self.failed) } else { String::new() }
    }
}

/// Whether this pass may un-hide an appid and rewrite the resolved-appid mirror.
///
/// Every input that could not be read must answer `false`. Un-hiding on a guess exposes
/// the Suite to an app the operator asked to hide from, and rewriting the mirror on a
/// guess erases the record that would let a later pass put it right -- after which the
/// appid stays hidden in the kernel with nothing on disk naming it.
fn may_retire(
    early: bool,
    installed_known: bool,
    conf_known: bool,
    live_known: bool,
    cache_known: bool,
) -> bool {
    !early && installed_known && conf_known && live_known && cache_known
}

/// Whether every mirrored appid joins this pass: the early pass cannot resolve packages,
/// and an unreadable hide list leaves the mirror as the only record of what was hidden.
fn mirror_feeds_desired(early: bool, list_known: bool) -> bool {
    early || !list_known
}

/// Whether this pass adds the DenyList's apps. With the hide list unreadable they are still
/// added, and recorded through mirror_merged so a later pass can un-hide them.
fn follows_denylist(follow_ksu: bool, early: bool) -> bool {
    follow_ksu && !early
}

/// Whether this pass adds its new keys to the mirror, removing none: an unreadable hide
/// list's DenyList apps, and the early pass's glob hits. Without the second, a glob taken off
/// before a late pass recorded its hits left those apps hidden with nothing naming them.
fn extends_mirror(early: bool, list_known: bool, cache_known: bool) -> bool {
    cache_known && (early || !list_known)
}

/// The mirror plus this pass's new keys, none removed; None when nothing is new.
fn mirror_merged(
    cache: &BTreeMap<String, u32>,
    desired: &BTreeMap<String, u32>,
) -> Option<BTreeMap<String, u32>> {
    let mut m = cache.clone();
    for (k, v) in desired {
        m.entry(k.clone()).or_insert(*v);
    }
    (m.len() > cache.len()).then_some(m)
}

/// Retire one appid the hide list no longer wants hidden.
///
/// The engine answers -ENOENT for an appid it is not currently hiding, which `nm` reports as a
/// non-zero exit. An entry whose package has since been uninstalled -- or anything that cleared
/// the IDR, `nomount vfs clear` included -- is therefore already retired, not a failure. Counting
/// it as one raised "those apps are not hidden" on a healthy device, and because the caller only
/// rewrites the resolved-appid mirror when `failed == 0`, the stale entry survived and the same
/// false alarm repeated on every `uid apply` until the next reboot.
fn retire_appid(nm: &Nm, live: &mut Vec<u32>, rep: &mut ApplyReport, old: u32) {
    if !live.iter().any(|u| appid(*u) == old) {
        rep.retired += 1;
        return;
    }
    if nm.uid_unblock(old).is_ok() {
        live.retain(|u| appid(*u) != old);
        rep.retired += 1;
    } else {
        rep.failed += 1;
    }
}

pub fn reapply_blocklist(nm: &Nm, early: bool) -> ApplyReport {
    let mut rep = ApplyReport {
        hidden: 0,
        skipped: 0,
        failed: 0,
        retired: 0,
        not_installed: 0,
        knob_refused: false,
    };

    let mode = blocklist::hide_isolated();
    if nm.set_hide_isolated(mode).is_err() && mode != blocklist::DEFAULT_HIDE_ISOLATED {
        rep.knob_refused = true;
        eprintln!(
            "nomount: this engine would not take the isolated-pool mode {mode} that \
             uidhide.conf asks for, so isolated processes are hidden as the engine's own \
             default instead. The hide list is unaffected; `nomount uid isolated both` \
             clears the setting."
        );
    }

    // `None` is "the mirror exists and could not be read", which is not the same answer as
    // "nothing is mirrored" -- see may_retire(). A MISSING file is empty, not unknown.
    let (cache, cache_known) = match blocklist::cache_read_checked() {
        Some(c) => (c, true),
        None => (BTreeMap::new(), false),
    };
    // An unreadable hide list is not an empty one: the mirror still names every appid an
    // earlier pass hid, so those stay hidden and nothing is un-hidden this pass.
    let (entries, list_known) = match blocklist::read() {
        Ok(e) => (e, true),
        Err(err) => {
            rep.failed += 1;
            eprintln!(
                "nomount: could not read the hide list ({err:#}) - the {} appid(s) in the \
                 resolved-appid mirror stay hidden and nothing is un-hidden this pass",
                cache.len()
            );
            (Vec::new(), false)
        }
    };
    // An unreadable config is NOT "stop following the DenyList". Read that way, every
    // DenyList-derived appid drops out of `desired`, and the retire pass below then
    // un-hides each one and reports "retired N, failed 0". Treated as unknown instead,
    // exactly like a DenyList that answered and then stopped.
    let (follow_ksu, conf_unreadable) = match blocklist::follow_ksu_denylist() {
        Some(v) => (v, false),
        None => (false, true),
    };
    if entries.is_empty() && cache.is_empty() && !follow_ksu && !conf_unreadable && cache_known {
        return rep;
    }
    // An engine that could not be asked which appids it holds is NOT an engine holding
    // none. Defaulted to empty, retire_appid() took its "this appid is already retired"
    // shortcut for every stale entry -- counting it retired without ever sending the
    // unblock -- and because uid_block() still succeeded, rep.failed stayed 0 and the
    // cache_replace() at the end of this function then erased the only record that those
    // appids were hidden. The app stayed hidden with nothing on disk naming it, which no
    // later pass could undo, and `uid unblock <glob>` printed "N package(s) un-hidden"
    // about work it had not done. The unblock path propagates this same error instead of
    // defaulting it, and the re-read in the hide loop below exists because it can fail.
    let live_res = nm.uid_list_live();
    let live_known = live_res.is_ok();
    let mut live = live_res.unwrap_or_default();

    let installed = if early { None } else { blocklist::installed_packages() };
    let installed_known = installed.is_some();
    let installed = installed.unwrap_or_default();
    // The early pass may read packages.list for globs, to hide and never to un-hide. Leaning
    // on the mirror alone missed what it lacks: an exact entry unblocked while a glob still
    // covers it (both share the package's key), or a glob that came in by `config import`.
    let early_pool = if early { blocklist::installed_packages() } else { None };
    let can_retire =
        may_retire(early, installed_known, !conf_unreadable, live_known, cache_known) && list_known;
    if !early && !installed_known {
        rep.failed += 1;
    }
    if conf_unreadable {
        rep.failed += 1;
        eprintln!(
            "nomount: could not read the per-UID settings, so whether the hide list follows \
             KernelSU's DenyList is unknown - every app already hidden is left hidden, and \
             nothing is un-hidden this pass"
        );
    }
    if !live_known {
        rep.failed += 1;
        eprintln!(
            "nomount: the engine could not be asked which appids it is hiding, so nothing is \
             un-hidden this pass and the resolved-appid mirror is left as it was - rewriting \
             it now would drop the record of an appid the kernel is still hiding"
        );
    }
    if !cache_known {
        rep.failed += 1;
        eprintln!(
            "nomount: the resolved-appid mirror could not be read, so which appids an earlier \
             pass hid is unknown - nothing is un-hidden this pass, and the mirror is left \
             exactly as it is rather than overwritten with a guess"
        );
    }
    let mut desired: BTreeMap<String, u32> = BTreeMap::new();
    let mut unresolved = 0u32;

    let mut denylist_unread = false;
    // The early pass cannot resolve packages, so it leans on the cache for these too.
    if follows_denylist(follow_ksu, early) {
        if !crate::ksu::available() {
            denylist_unread = true;
            eprintln!(
                "nomount: the hide list is set to follow KernelSU's DenyList, but no KernelSU \
                 driver answered - the apps it covers are left exactly as they are. Turn it off \
                 with `nomount uid ksu off` if this kernel has no KernelSU."
            );
        } else {
            match blocklist::ksu_denylist(&installed) {
                Some(hits) => desired.extend(hits),
                None => {
                    denylist_unread = true;
                    rep.failed += 1;
                    eprintln!(
                        "nomount: KernelSU answered for some apps and then stopped - the \
                         DenyList is treated as unread, so nothing it covers is un-hidden"
                    );
                }
            }
        }
    }

    for e in &entries {
        if blocklist::is_pattern(e) {
            let pool = match (early, &early_pool) {
                (false, _) => installed.as_slice(),
                (true, Some(p)) => p.as_slice(),
                (true, None) => continue,
            };
            match blocklist::expand(e, pool) {
                Ok(hits) => {
                    if hits.is_empty() {
                        rep.skipped += 1;
                    }
                    for (pkg, uid) in hits {
                        if uid < blocklist::FIRST_APP_APPID {
                            if blocklist::redact_hide_list() {
                                eprintln!(
                                    "nomount: a hide-list glob matches a package whose appid \
                                     {uid} is below the app range - not hiding from it"
                                );
                            } else {
                                eprintln!(
                                    "nomount: {e} matches {pkg} (appid {uid}, below the app \
                                     range) - not hiding from it; add it explicitly with \
                                     `uid block --force`"
                                );
                            }
                            rep.skipped += 1;
                            continue;
                        }
                        desired.insert(pkg, uid);
                    }
                }
                Err(err) => {
                    if blocklist::redact_hide_list() {
                        eprintln!("nomount: skipping an invalid hide-list glob: {err:#}");
                    } else {
                        eprintln!("nomount: skipping hide-list glob {e:?}: {err:#}");
                    }
                    // Pattern::parse deliberately keeps the entry OUT of {err}: the
                    // redacting branch above prints {err} verbatim, and a glob is a
                    // package name the user is hiding behind.
                    rep.skipped += 1;
                }
            }
            continue;
        }

        let resolved = if early {
            blocklist::resolve_early(e, &cache)
        } else {
            blocklist::resolve_in(e, &installed)
        };
        match resolved {
            Ok(Resolved::Uid(uid)) => {
                desired.insert(e.clone(), uid);
            }
            // Resolved against an empty map: unknown, not absent.
            Ok(Resolved::NotInstalled) if !early && !installed_known => unresolved += 1,
            Ok(Resolved::NotInstalled) => rep.not_installed += 1,
            Err(err) => {
                if blocklist::redact_hide_list() {
                    eprintln!("nomount: skipping an unresolvable hide-list entry: {err:#}");
                } else {
                    eprintln!("nomount: skipping hide-list entry {e:?}: {err:#}");
                }
                rep.skipped += 1;
            }
        }
    }
    if unresolved > 0 {
        eprintln!(
            "nomount: packages.list could not be read, so {unresolved} named entr(ies) could \
             not be resolved this pass - counted as skipped, not as not installed"
        );
        rep.skipped += unresolved;
    }

    if mirror_feeds_desired(early, list_known) {
        for (pkg, uid) in &cache {
            desired.entry(pkg.clone()).or_insert(*uid);
        }
    }

    let paused = blocklist::paused();
    let mut now_hidden: Vec<(u32, f64)> = Vec::new();
    for (key, uid) in &desired {
        let uid = *uid;
        if can_retire {
            if let Some(old) = cache.get(key) {
                if *old != uid && !desired.values().any(|v| *v == *old) {
                    retire_appid(nm, &mut live, &mut rep, *old);
                }
            }
        }
        if paused.contains(&appid(uid)) {
            continue;
        }
        if live.iter().any(|u| appid(*u) == uid) {
            rep.hidden += 1;
        } else if nm.uid_block(uid).is_ok() {
            live.push(uid);
            now_hidden.extend(blocklist::uptime().map(|t| (uid, t)));
            rep.hidden += 1;
        } else if nm
            .uid_list_live()
            .map(|v| v.iter().any(|u| appid(*u) == uid))
            .unwrap_or(false)
        {
            rep.hidden += 1;
        } else {
            rep.failed += 1;
        }
    }
    blocklist::note_hidden(&now_hidden);

    if extends_mirror(early, list_known, cache_known) {
        if let Some(merged) = mirror_merged(&cache, &desired) {
            if !list_known {
                eprintln!(
                    "nomount: the hide list is unreadable - {} new DenyList app(s) hidden and \
                     added to the resolved-appid mirror, so a later pass can still un-hide them",
                    merged.len() - cache.len()
                );
            }
            blocklist::cache_replace(&merged);
        }
    }

    if can_retire {
        let mut kept: BTreeMap<String, u32> = BTreeMap::new();
        for (key, old) in &cache {
            if desired.contains_key(key) {
                continue;
            }
            if desired.values().any(|v| *v == *old) {
                continue;
            }
            // Unread is not empty: what the DenyList covered stays hidden and stays recorded.
            if denylist_unread
                && cache.iter().any(|(k, v)| *v == *old && blocklist::ksu_pkg(k).is_some())
            {
                kept.insert(key.clone(), *old);
                continue;
            }
            retire_appid(nm, &mut live, &mut rep, *old);
        }
        desired.extend(kept);
        // A pause of an app nothing hides any more is over.
        for id in paused.iter().filter(|id| !desired.values().any(|v| appid(*v) == **id)) {
            if let Err(e) = blocklist::set_paused(*id, false) {
                eprintln!("nomount: {e:#}");
            }
        }
        if rep.failed == 0 {
            blocklist::cache_replace(&desired);
        } else {
            // Apps hidden just now still get their row, or no later pass could un-hide them.
            if let Some(merged) = mirror_merged(&cache, &desired) {
                blocklist::cache_replace(&merged);
            }
            eprintln!(
                "nomount: {} hide-list entr(ies) could not be applied, so nothing is dropped \
                 from the resolved-appid mirror - that would lose the record of an appid the \
                 kernel is still hiding",
                rep.failed
            );
        }
    }

    rep
}

fn report_ksu_source(nm: &Nm) -> Result<()> {
    let setting = blocklist::follow_ksu_denylist();
    println!(
        "follow KernelSU DenyList\t{}",
        match setting {
            Some(true) => "on",
            Some(false) => "off",
            None => "unknown - uidhide.conf could not be read",
        }
    );
    let following = setting.unwrap_or(false);
    let Some(info) = crate::ksu::info() else {
        println!("KernelSU driver\tno answer - nothing to follow");
        return Ok(());
    };
    println!("KernelSU driver\tversion {} · uapi {}", info.version, info.uapi_version);
    match crate::ksu::global_umount_default() {
        Some(true) => println!(
            "global \"umount modules by default\"\tON - covers every app without its own profile"
        ),
        Some(false) => println!("global \"umount modules by default\"\toff"),
        None => println!("global \"umount modules by default\"\tunreadable"),
    }
    let Some(installed) = blocklist::installed_packages() else {
        println!("DenyList covers\tunknown - package map unreadable");
        return Ok(());
    };
    let total = installed.len();
    match blocklist::ksu_denylist(&installed) {
        Some(hits) => {
            println!("DenyList covers\t{} of {total} installed package(s)", hits.len());
            // Listed whether or not it is followed: an app set to "Umount modules" in
            // KernelSU and not hidden here is the case the WebUI offers to fix.
            let live = nm.uid_list_live().ok();
            for (key, uid) in &hits {
                let pkg = blocklist::ksu_pkg(key).unwrap_or(key.as_str());
                let state = match &live {
                    Some(l) if l.iter().any(|u| appid(*u) == appid(*uid)) => "live",
                    Some(_) if following => "not applied",
                    Some(_) => "not hidden",
                    None => "unknown",
                };
                println!("  {pkg}\tuid {uid} · {state}");
            }
        }
        None => println!("DenyList covers\tunreadable"),
    }
    Ok(())
}

fn parse_isolated_mode(s: &str) -> Option<u32> {
    match s.trim().to_ascii_lowercase().as_str() {
        "both" | "all" | "3" => Some(3),
        "appzygote" | "app_zygote" | "1" => Some(1),
        "platform" | "isolated" | "2" => Some(2),
        "off" | "none" | "0" => Some(0),
        _ => None,
    }
}

fn list_winners(rows: &[(Option<u32>, bool)]) -> BTreeMap<u32, usize> {
    let mut winner: BTreeMap<u32, usize> = BTreeMap::new();
    for (i, (appid, glob)) in rows.iter().enumerate() {
        let Some(a) = *appid else { continue };
        match winner.get(&a) {
            None => {
                winner.insert(a, i);
            }
            Some(&w) if rows[w].1 && !*glob => {
                winner.insert(a, i);
            }
            _ => {}
        }
    }
    winner
}

fn isolated_mode_name(mode: u32) -> &'static str {
    match mode {
        0 => "off - neither pool is hidden from",
        1 => "appzygote - app-zygote pool (90000-98999) only",
        2 => "platform - platform isolated pool (99000-99999) only",
        _ => "both - every isolated process (default)",
    }
}

pub fn handle_uid(action: UidAction) -> Result<()> {
    let nm = Nm::new();
    match action {
        UidAction::Block { target, force } => {
            let t = target.trim();
            if t.is_empty() {
                bail!("nothing to hide: give a package name, a uid, or a glob");
            }
            if target.contains(['\n', '\r', '\t']) || t.starts_with('#') {
                bail!(
                    "{target:?} cannot be stored: a newline, a tab and a leading '#' are the \
                     hide list's own syntax, so the entry would not survive being written and \
                     read back"
                );
            }
            if blocklist::is_pattern(&target) {
                if let Some(parsed) = blocklist::Pattern::parse(&target) {
                    parsed?;
                }
                // installed_packages() is an Option so that "could not read the map" stays
                // distinguishable from "no packages" - unwrap_or_default() collapsed the two,
                // and an empty map makes both guards below pass vacuously: the glob matches
                // nothing, so it is never too broad and never reaches below the app range.
                let installed = match blocklist::installed_packages() {
                    Some(m) => m,
                    None if force => Default::default(),
                    None => bail!(
                        "{target} is a glob and the installed-package map could not be read, so \
                         how many apps it would hide from - and whether any is below the app \
                         range - cannot be checked. Add the package by exact name, retry when \
                         `pm list packages` works, or pass --force to add it unchecked."
                    ),
                };
                let hits = blocklist::expand(&target, &installed)?;
                const GLOB_HIT_CEILING: usize = 24;
                if hits.len() > GLOB_HIT_CEILING && !force {
                    bail!(
                        "{target} matches {} installed package(s). A glob this broad hides \
                         your module content from all of them, RRO overlays included, and is \
                         almost always a typo. Narrow it, or pass --force if you mean it.",
                        hits.len()
                    );
                }
                if let Some((pkg, uid)) = hits.iter().find(|(_, u)| *u < blocklist::FIRST_APP_APPID)
                {
                    bail!(
                        "{target} matches {pkg} (appid {uid}), below the app range - hiding from \
                         it would hide injections from Android itself. Narrow the glob, or hide \
                         that package explicitly with `uid block {pkg} --force`"
                    );
                }
                blocklist::add(&target)?;
                let _pass = pass_guard();
                let rep = reapply_blocklist(&nm, false);
                println!(
                    "ok: {target} saved - matches {} installed package(s), now hiding {}{}",
                    hits.len(),
                    rep.hidden,
                    rep.fail_note()
                );
                if rep.failed > 0 {
                    bail!("{} hide-list entr(ies) could not be applied", rep.failed);
                }
                return Ok(());
            }
            let resolved = blocklist::resolve(&target)?;
            if let Resolved::Uid(uid) = resolved {
                if uid < blocklist::FIRST_APP_APPID && !force {
                    bail!(
                        "{target} is appid {uid}, below the app range - hiding from it hides injections from Android itself (1000 = system_server: RRO and framework patches revert to stock; 2000 = shell: the health canary then reports a permanent inconsistency; 0 = root). Pass --force if that is really what you want."
                    );
                }
            }
            blocklist::add(&target)?;
            let _pass = pass_guard();
            match resolved {
                Resolved::Uid(uid) => {
                    blocklist::set_paused(appid(uid), false)?;
                    blocklist::cache_put(&target, uid);
                    let already = nm.uid_list_live().unwrap_or_default().iter().any(|u| appid(*u) == appid(uid));
                    if already {
                        println!("ok: {target} (uid {uid}) already hidden - saved so it persists");
                    } else {
                        nm.uid_block(uid)?;
                        blocklist::note_hidden(blocklist::uptime().map(|t| (uid, t)).as_slice());
                        println!("ok: {target} (uid {uid}) hidden - persists across reboots");
                    }
                }
                Resolved::NotInstalled => {
                    println!("ok: {target} saved - not installed now, will apply when it is");
                }
            }
        }
        UidAction::Unblock { target } => {
            if blocklist::is_pattern(&target) {
                // Read before the entry goes: afterwards nothing says which apps it matched.
                let installed = blocklist::installed_packages();
                // A glob never hides below the app range, so those matches were never its own.
                let ours: Vec<(String, u32)> = installed
                    .as_deref()
                    .and_then(|i| blocklist::expand(&target, i).ok())
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(_, u)| appid(*u) >= blocklist::FIRST_APP_APPID)
                    .collect();
                let existed = blocklist::remove(&target)?;
                let _pass = pass_guard();
                let rep = reapply_blocklist(&nm, false);
                if existed {
                    // Checked against the engine, not the re-apply's counts, which cover
                    // every entry and could not say whether this glob's apps came out.
                    match (installed.as_deref(), blocklist::read(), nm.uid_list_live()) {
                        (Some(inst), Ok(survivors), Ok(live)) => println!(
                            "{}{}",
                            glob_unblock_message(&target, &ours, &live, |id| {
                                still_covered_by(&survivors, inst, id)
                            }),
                            rep.fail_note()
                        ),
                        _ => println!("{}{}", glob_unchecked_message(&target), rep.fail_note()),
                    }
                } else {
                    println!("{}", glob_absent_message(&target));
                }
                if rep.failed > 0 {
                    bail!("{} hide-list entr(ies) could not be re-applied", rep.failed);
                }
                return Ok(());
            }
            let cached = blocklist::cache_read().get(target.trim()).copied();
            let existed = blocklist::remove(&target)?;
            let _pass = pass_guard();
            match blocklist::resolve(&target)? {
                Resolved::Uid(uid) => {
                    let live = nm.uid_list_live().with_context(|| {
                        format!(
                            "{target} was removed from the hide list, but the engine could not \
                             be asked which appids it is hiding - it may still be hidden"
                        )
                    })?;
                    let survivors = blocklist::read().with_context(|| {
                        format!(
                            "{target} was removed from the hide list, but the rest of the list \
                             could not be read to check that no other entry still hides uid {uid} \
                             - it is left hidden"
                        )
                    })?;
                    // Un-hiding is the direction that cannot be taken back by guesswork: with
                    // an empty map still_covered_by() finds no surviving entry, so an app a
                    // glob entry still covers was un-hidden. reapply_blocklist already gates
                    // its retirement on installed.is_some() for exactly this reason.
                    let Some(installed) = blocklist::installed_packages() else {
                        bail!(
                            "{target} was removed from the hide list, but the installed-package \
                             map could not be read, so whether another entry still hides uid \
                             {uid} is unknown - it is left hidden. Retry when `pm list packages` \
                             works."
                        );
                    };
                    let was_live = live.iter().any(|u| appid(*u) == appid(uid));
                    let covered = still_covered_by(&survivors, &installed, appid(uid));
                    if covered.is_none() {
                        blocklist::set_paused(appid(uid), false)?;
                    }
                    let kept = covered.filter(|_| was_live);
                    if was_live && kept.is_none() {
                        nm.uid_unblock(uid)?;
                    }
                    let mut retired_old = false;
                    if let Some(old) = cached {
                        if old != uid
                            && live.iter().any(|u| appid(*u) == old)
                            && still_covered_by(&survivors, &installed, old).is_none()
                        {
                            nm.uid_unblock(old).with_context(|| {
                                format!(
                                    "{target}: appid {old} is still hidden and nothing on disk \
                                     names it any more - re-add it with `nomount uid block \
                                     {target}` and retry, or clear the engine with \
                                     `nomount vfs clear`"
                                )
                            })?;
                            retired_old = true;
                        }
                    }
                    match kept {
                        Some(other) => {
                            println!("{}", covered_message(&target, uid, existed, &other.to_string()));
                        }
                        None => {
                            let unhid = was_live || retired_old;
                            println!("{}", unblock_message(&target, Some(uid), existed, unhid));
                        }
                    }
                }
                Resolved::NotInstalled => {
                    let mut unhid = false;
                    if let Some(old) = cached {
                        let live = nm.uid_list_live().with_context(|| {
                            format!(
                                "{target} was removed from the hide list, but the engine could \
                                 not be asked whether appid {old} is still hidden"
                            )
                        })?;
                        let survivors = blocklist::read().with_context(|| {
                            format!(
                                "{target} was removed from the hide list, but the rest of the \
                                 list could not be read to check that no other entry still hides \
                                 appid {old} - it is left hidden"
                            )
                        })?;
                        // Same reasoning as the uid path above: an unreadable map must not
                        // read as "nothing else covers this appid".
                        let Some(installed) = blocklist::installed_packages() else {
                            bail!(
                                "{target} was removed from the hide list, but the \
                                 installed-package map could not be read, so whether another \
                                 entry still hides appid {old} is unknown - it is left hidden. \
                                 Retry when `pm list packages` works."
                            );
                        };
                        if live.iter().any(|u| appid(*u) == old)
                            && still_covered_by(&survivors, &installed, old).is_none()
                        {
                            nm.uid_unblock(old).with_context(|| {
                                format!(
                                    "{target}: appid {old} is still hidden and nothing on disk \
                                     names it any more - re-add it with `nomount uid block \
                                     {target}` and retry, or clear the engine with \
                                     `nomount vfs clear`"
                                )
                            })?;
                            unhid = true;
                        }
                    }
                    println!("{}", unblock_message(&target, None, existed, unhid));
                }
            }
        }
        UidAction::Pause { target } => {
            let target = target.trim();
            let Resolved::Uid(uid) = blocklist::resolve(target)? else {
                bail!("{target} is not installed");
            };
            let _pass = crate::mount::edit_lock()?;
            let is_live = |live: Vec<u32>| live.iter().any(|u| appid(*u) == appid(uid));
            if !is_live(nm.uid_list_live()?) {
                if blocklist::paused().contains(&appid(uid)) {
                    println!("ok: {target} is already shown until the next reboot");
                    return Ok(());
                }
                bail!("{target} is not hidden now, so there is nothing to pause");
            }
            let installed = blocklist::installed_packages().unwrap_or_default();
            if still_covered_by(&blocklist::read()?, &installed, appid(uid)).is_none() {
                bail!(
                    "{target} is hidden but not on your hide list, so nothing would hide it \
                     again - save it first with `nomount uid block {target}`"
                );
            }
            blocklist::set_paused(appid(uid), true)?;
            if let Err(e) = nm.uid_unblock(uid) {
                blocklist::set_paused(appid(uid), false)?;
                return Err(e).with_context(|| format!("{target} stays hidden"));
            }
            println!("ok: {target} (uid {uid}) shown until the next reboot - the hide list is unchanged");
            if blocklist::apk_scope().is_ok_and(|v| v.contains(&appid(uid))) {
                println!("note: {target} is also in apkscope, so app files kept from it there stay hidden");
            }
        }
        UidAction::Resume { target } => {
            let target = target.trim();
            let Resolved::Uid(uid) = blocklist::resolve(target)? else {
                bail!("{target} is not installed");
            };
            let _pass = crate::mount::edit_lock()?;
            let is_live = |live: Vec<u32>| live.iter().any(|u| appid(*u) == appid(uid));
            let was = blocklist::paused().contains(&appid(uid));
            if !was && is_live(nm.uid_list_live()?) {
                println!("ok: {target} is already hidden");
                return Ok(());
            }
            blocklist::set_paused(appid(uid), false)?;
            reapply_blocklist(&nm, false);
            if !is_live(nm.uid_list_live()?) {
                let installed = blocklist::installed_packages().unwrap_or_default();
                if still_covered_by(&blocklist::read()?, &installed, appid(uid)).is_none() {
                    bail!("{target} is no longer on your hide list, so it is not hidden");
                }
                blocklist::set_paused(appid(uid), was)?;
                bail!("{target} could not be hidden, so it is still shown - try again");
            }
            println!("ok: {target} (uid {uid}) hidden again");
        }
        UidAction::List { json } => {
            let persisted = blocklist::read()?;
            let live_res = nm.uid_list_live();
            let engine_unknown = live_res.is_err();
            let live = live_res.unwrap_or_default();
            let paused = blocklist::paused();
            let state_of = |uid: u32| -> &'static str {
                if engine_unknown {
                    "engine unreadable"
                } else if live.iter().any(|u| appid(*u) == appid(uid)) {
                    "live"
                } else if paused.contains(&appid(uid)) {
                    "shown until reboot"
                } else {
                    "saved, not applied"
                }
            };
            struct Line {
                appid: Option<u32>,
                uid: Option<u32>,
                glob: bool,
                entry: String,
                name: String,
                text: String,
            }
            // Text lines that are not rows: printed as they come, or gathered for --json.
            let mut notes: Vec<String> = Vec::new();
            let mut note = |s: String| {
                if json {
                    notes.push(s);
                } else {
                    println!("{s}");
                }
            };
            let mut lines: Vec<Line> = Vec::new();

            let installed_opt = blocklist::installed_packages();
            let installed = installed_opt.clone().unwrap_or_default();
            for e in &persisted {
                if blocklist::is_pattern(e) {
                    let mut note: Option<String> = None;
                    if installed_opt.is_none() {
                        note = Some(format!("{e}\tglob · package map unreadable"));
                    } else {
                        match blocklist::expand(e, &installed) {
                            Ok(hits) if hits.is_empty() => {
                                note = Some(format!("{e}\tglob · no match"));
                            }
                            Ok(hits) => {
                                for (pkg, uid) in hits {
                                    let text =
                                        format!("{pkg}\tvia {e} · uid {uid} · {}", state_of(uid));
                                    lines.push(Line {
                                        appid: Some(appid(uid)),
                                        uid: Some(uid),
                                        glob: true,
                                        entry: e.clone(),
                                        name: pkg,
                                        text,
                                    });
                                }
                            }
                            Err(err) => note = Some(format!("{e}\tinvalid glob: {err:#}")),
                        }
                    }
                    if let Some(text) = note {
                        lines.push(Line {
                            appid: None,
                            uid: None,
                            glob: true,
                            entry: e.clone(),
                            name: e.clone(),
                            text,
                        });
                    }
                    continue;
                }
                let (row_uid, text) = match blocklist::resolve(e) {
                    Ok(Resolved::Uid(uid)) => {
                        (Some(uid), format!("{e}\tuid {uid} · {}", state_of(uid)))
                    }
                    Ok(Resolved::NotInstalled) => (None, format!("{e}\tnot installed")),
                    Err(err) => (None, format!("{e}\tunresolved - {err:#}")),
                };
                lines.push(Line {
                    appid: row_uid.map(appid),
                    uid: row_uid,
                    glob: false,
                    entry: e.clone(),
                    name: e.clone(),
                    text,
                });
            }
            // `.unwrap_or(false)` here meant an unreadable uidhide.conf dropped this whole
            // section in silence, so `uid list` under-reported what is hidden and said
            // nothing about why -- while still_covered_by() reads the same unreadable file as
            // "following" and report_ksu_source() prints "unknown". Three callers, three
            // answers. An unreadable package map did the same thing one branch up, where the
            // glob arm already says "package map unreadable".
            let follow = blocklist::follow_ksu_denylist();
            if follow.is_none() {
                note(
                    "KernelSU DenyList\tunknown - uidhide.conf could not be read, so whether it \
                     is followed is unknown and nothing below accounts for the apps it covers"
                        .to_string(),
                );
            } else if follow == Some(true) && installed_opt.is_none() {
                note(
                    "KernelSU DenyList\tfollowed, but the installed-package map could not be \
                     read, so which apps it covers cannot be listed"
                        .to_string(),
                );
            }
            if follow == Some(true) && installed_opt.is_some() {
                match blocklist::ksu_denylist(&installed) {
                    Some(hits) => {
                        for (key, uid) in hits {
                            let pkg =
                                blocklist::ksu_pkg(&key).unwrap_or(key.as_str()).to_string();
                            let text = format!(
                                "{pkg}\tvia KernelSU DenyList · uid {uid} · {}",
                                state_of(uid)
                            );
                            lines.push(Line {
                                appid: Some(appid(uid)),
                                uid: Some(uid),
                                glob: true,
                                entry: "KernelSU DenyList".to_string(),
                                name: pkg,
                                text,
                            });
                        }
                    }
                    None => note(
                        "KernelSU DenyList\tfollowed, but the kernel did not answer this time"
                            .to_string(),
                    ),
                }
            }
            let winner =
                list_winners(&lines.iter().map(|l| (l.appid, l.glob)).collect::<Vec<_>>());
            let mut rows: Vec<J> = Vec::new();
            let row = |l: &Line, also: &[&str]| {
                let (_, detail) = l.text.split_once('\t').unwrap_or(("", l.text.as_str()));
                let via = if l.entry == "KernelSU DenyList" {
                    J::s("denylist")
                } else if l.glob && l.appid.is_some() {
                    J::s("glob")
                } else {
                    J::Null
                };
                J::Obj(vec![
                    ("name", J::s(l.name.as_str())),
                    ("entry", J::s(l.entry.as_str())),
                    ("via", via),
                    ("uid", l.uid.map_or(J::Null, |u| J::Num(i64::from(u)))),
                    ("state", J::s(l.uid.map_or(detail, |u| state_of(u)))),
                    ("also", J::Arr(also.iter().map(|s| J::s(*s)).collect())),
                ])
            };
            for (i, l) in lines.iter().enumerate() {
                let Some(a) = l.appid else {
                    if json {
                        rows.push(row(l, &[]));
                    } else {
                        println!("{}", l.text);
                    }
                    continue;
                };
                if winner[&a] != i {
                    continue;
                }
                let mut also: Vec<&str> = Vec::new();
                for o in lines.iter().filter(|o| o.appid == Some(a)) {
                    let label = if o.entry != l.entry {
                        o.entry.as_str()
                    } else if o.name != l.name {
                        o.name.as_str()
                    } else {
                        continue;
                    };
                    if !also.contains(&label) {
                        also.push(label);
                    }
                }
                if json {
                    rows.push(row(l, &also));
                } else if also.is_empty() {
                    println!("{}", l.text);
                } else {
                    println!("{} · also covered by {}", l.text, also.join(", "));
                }
            }
            for uid in &live {
                if !winner.contains_key(&appid(*uid)) {
                    let name =
                        blocklist::package_for_uid(*uid).unwrap_or_else(|| format!("uid {uid}"));
                    if json {
                        rows.push(J::Obj(vec![
                            ("name", J::s(name)),
                            ("entry", J::Null),
                            ("via", J::Null),
                            ("uid", J::Num(i64::from(*uid))),
                            ("state", J::s("live, not saved")),
                            ("also", J::Arr(Vec::new())),
                        ]));
                    } else {
                        println!("{name}\tuid {uid} · live, not saved");
                    }
                }
            }

            if persisted.is_empty() && live.is_empty() {
                if engine_unknown {
                    note(
                        "hide list empty\tengine unreadable - cannot say what the kernel is hiding"
                            .to_string(),
                    );
                } else if !json {
                    println!("no blocked apps");
                }
            }
            if json {
                let doc = J::Obj(vec![
                    ("engine_readable", J::Bool(!engine_unknown)),
                    ("rows", J::Arr(rows)),
                    ("notes", J::Arr(notes.into_iter().map(J::Str).collect())),
                ]);
                println!("{}", doc.render());
            }
        }
        UidAction::Apply { early } => {
            let _pass = pass_guard();
            let rep = reapply_blocklist(&nm, early);
            println!(
                "hidden {}, not installed {}, skipped {}, retired {}, failed {}{}",
                rep.hidden,
                rep.not_installed,
                rep.skipped,
                rep.retired,
                rep.failed,
                if rep.knob_refused { " · isolated-pool knob refused" } else { "" }
            );
            if rep.failed > 0 {
                bail!("{} entr(ies) could not be applied", rep.failed);
            }
        }
        UidAction::Preset { name, dry_run, globs } => {
            let Some(name) = name else {
                println!("available presets:");
                for (n, desc) in crate::presets::ALL {
                    let count = crate::presets::entries(n).map(|e| e.len()).unwrap_or(0);
                    println!("  {n}\t{desc} ({count} entries)");
                }
                println!("\nadd with: nomount uid preset <name>");
                return Ok(());
            };
            let Some(mut entries) = crate::presets::entries(&name) else {
                bail!("unknown preset {name:?} - try `nomount uid preset` for the list");
            };
            if globs {
                entries.retain(|e| blocklist::is_pattern(e));
            }
            if dry_run {
                for e in &entries {
                    println!("{e}");
                }
                println!("\n{} entr(ies) - not added (--dry-run)", entries.len());
                return Ok(());
            }
            let added = blocklist::add_many(&entries)?;
            let _pass = pass_guard();
            let rep = reapply_blocklist(&nm, false);
            println!(
                "preset {name}: {added} new, {} already present · now hiding {}{}",
                entries.len() - added,
                rep.hidden,
                rep.fail_note()
            );
            if rep.failed > 0 {
                bail!("{} preset entr(ies) could not be applied", rep.failed);
            }
        }
        UidAction::Ksu { state, force } => {
            let on = match state.as_deref().map(str::trim) {
                None => {
                    report_ksu_source(&nm)?;
                    return Ok(());
                }
                Some(s) => match s.to_ascii_lowercase().as_str() {
                    "on" | "1" | "true" | "yes" | "enable" => true,
                    "off" | "0" | "false" | "no" | "disable" => false,
                    _ => bail!("unknown state '{s}' - use on | off, or omit it to see the state"),
                },
            };
            if on {
                if !crate::ksu::available() {
                    bail!(
                        "no KernelSU driver answered, so there is no DenyList to follow. If this \
                         kernel does have KernelSU, run this as root."
                    );
                }
                if crate::ksu::global_umount_default() == Some(true) && !force {
                    bail!(
                        "KernelSU's global \"Umount modules by default\" is ON, which means its \
                         DenyList covers every app that has no profile of its own. Following it \
                         would hide the Suite's injections from effectively every app on the \
                         device - your modules would stop reaching all of them. Turn that switch \
                         off in the manager and profile the apps you actually want hidden from, \
                         or pass --force if you really mean every app."
                    );
                }
            }
            let _pass = pass_guard();
            blocklist::set_follow_ksu_denylist(on)?;
            let rep = reapply_blocklist(&nm, false);
            println!(
                "ok: KernelSU DenyList {} · now hiding {}, retired {}{}",
                if on { "followed" } else { "no longer followed" },
                rep.hidden,
                rep.retired,
                rep.fail_note()
            );
            if rep.failed > 0 {
                bail!("{} hide-list entr(ies) could not be applied", rep.failed);
            }
        }
        UidAction::Isolated { mode } => match mode {
            None => println!("{}", isolated_mode_name(blocklist::hide_isolated())),
            Some(m) => {
                let Some(v) = parse_isolated_mode(&m) else {
                    bail!("unknown mode '{m}' - use both | appzygote | platform | off");
                };
                let _pass = pass_guard();
                // Persist BEFORE programming. The engine's copy is volatile and
                // reapply_blocklist() re-programs it from this file on every boot, so the file
                // is the source of truth. Programming first left the kernel ahead of the
                // config whenever the write failed -- the mode reverted at the next reboot
                // and `nomount uid isolated` reported the config's old value while the engine
                // held the new one. This way a refusal is reported with the intent recorded,
                // and the boot pass retries it and says so (ApplyReport::knob_refused).
                blocklist::set_hide_isolated(v)?;
                nm.set_hide_isolated(v).map_err(|e| {
                    e.context(
                        "saved, but this engine would not take the isolated-pool knob (kernel \
                         too old?). The setting is on disk and every boot will retry it; \
                         `nomount uid isolated both` clears it.",
                    )
                })?;
                println!("ok: {}", isolated_mode_name(v));
            }
        },
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_unhide_reports_its_own_apps() {
        let ours = vec![
            ("com.x.bank".to_string(), 10_101),
            ("com.x.pay".to_string(), 10_102),
            ("com.x.shop".to_string(), 10_103),
        ];
        let none = |_| None;
        assert_eq!(
            glob_unblock_message("com.x.*", &[], &[10_200], none),
            "ok: com.x.* removed - it matched no installed app"
        );
        // A secondary user's uid is the same app.
        assert_eq!(
            glob_unblock_message("com.x.*", &ours, &[10_200, 1_010_200], none),
            "ok: com.x.* removed - its 3 app(s) un-hidden"
        );
        let by = |id: u32| (id == 10_101).then(|| "*.bank".to_string());
        let m = glob_unblock_message("com.x.*", &ours, &[1_010_101], by);
        assert_eq!(
            m,
            "ok: com.x.* removed - 2 of its 3 app(s) un-hidden; com.x.bank stays hidden, \
             because *.bank still covers it"
        );
        let m = glob_unblock_message("com.x.*", &ours, &[10_101, 10_103], by);
        assert_eq!(
            m,
            "ok: com.x.* removed - 1 of its 3 app(s) un-hidden; 2 stay hidden: com.x.bank \
             (*.bank), com.x.shop (could not be un-hidden)"
        );
        assert!(glob_unblock_message("com.x.*", &ours, &[10_102], none).contains("stays hidden: it"));
    }

    // Each refusal fires before an nm process is spawned, so this needs no engine.
    #[test]
    fn vfs_add_refuses_unsafe_targets_before_touching_the_engine() {
        for t in ["system/etc/x", "/product/../product/etc/x", "/system", "/my_product/etc/x"] {
            let r = handle_vfs(VfsAction::Add {
                virtual_path: t.into(),
                real_path: "/data/adb/x".into(),
                uid_excluded: None,
            });
            let e = format!("{:#}", r.expect_err(t));
            assert!(e.starts_with("refusing "), "{t}: {e}");
        }
    }

    #[test]
    fn clear_keeps_my_partition_rules_and_drops_children_first() {
        let live = crate::nm::parse_list(
            "/system/etc/a -> /data/adb/modules/m/system/etc/a
             /system/etc (virtual dir)
             /my_stock/app/X (whiteout)
             /system/etc/my_x.xml -> /data/adb/modules/m/system/etc/my_x.xml
",
        );
        let (kept, drop) = clear_split(&live);
        assert_eq!(kept, 1);
        let t: Vec<&Path> = drop.iter().map(|r| r.target.as_path()).collect();
        assert!(t.contains(&Path::new("/system/etc/my_x.xml")) && t.contains(&Path::new("/system/etc/a")));
        assert!(!t.contains(&Path::new("/system/etc")), "a synthetic parent goes with its last child");
        assert!(!t.iter().any(|t| t.starts_with("/my_stock")));
    }

    #[test]
    fn an_unreadable_hide_list_is_wired_to_keep_and_extend_the_mirror() {
        let src = include_str!("handlers.rs");
        let body = &src[src.find("pub fn reapply_blocklist(").unwrap()..];
        let body = &body[..body.find("\nfn report_ksu_source").unwrap()];
        for needle in [
            "may_retire(early, installed_known, !conf_unreadable, live_known, cache_known) && list_known",
            "if follows_denylist(follow_ksu, early) {",
            "if mirror_feeds_desired(early, list_known) {",
            "if extends_mirror(early, list_known, cache_known) {",
            "let early_pool = if early { blocklist::installed_packages() } else { None };",
            "(true, Some(p)) => p.as_slice(),",
            "if paused.contains(&appid(uid)) {",
        ] {
            assert!(body.contains(needle), "reapply_blocklist lost: {needle}");
        }
    }

    #[test]
    fn an_input_that_could_not_be_read_never_retires_or_rewrites_the_mirror() {
        // The one case that may un-hide: a late pass with every input readable.
        assert!(may_retire(false, true, true, true, true));
        assert!(mirror_feeds_desired(false, false), "an unreadable hide list keeps the mirror");
        assert!(mirror_feeds_desired(true, true) && !mirror_feeds_desired(false, true));
        assert!(follows_denylist(true, false), "an unread hide list still follows the DenyList");
        assert!(extends_mirror(true, true, true), "the early pass records its glob hits");
        assert!(extends_mirror(false, false, true) && !extends_mirror(false, true, true));
        assert!(!extends_mirror(true, true, false), "an unread mirror is never rewritten");
        assert!(!follows_denylist(true, true) && !follows_denylist(false, false));
        let cache: BTreeMap<String, u32> = [("a".to_string(), 10100)].into();
        let mut desired = cache.clone();
        assert!(mirror_merged(&cache, &desired).is_none());
        desired.insert("b".to_string(), 10200);
        let m = mirror_merged(&cache, &desired).expect("a new DenyList hit is recorded");
        assert_eq!(m.get("a"), Some(&10100));
        assert_eq!(m.get("b"), Some(&10200));
        let only_new: BTreeMap<String, u32> = [("b".to_string(), 10200)].into();
        assert_eq!(mirror_merged(&cache, &only_new).unwrap().len(), 2, "nothing is removed");

        // Each input on its own is enough to stop it. `live` and `cache` are the two this
        // test exists for: both were defaulted to empty, so a failed read read as "the
        // kernel is hiding nothing" / "no earlier pass hid anything", the retire pass
        // counted every stale appid retired without sending an unblock, and the mirror was
        // then overwritten -- leaving the appid hidden with nothing on disk naming it.
        assert!(!may_retire(false, true, true, false, true), "unreadable live uid list");
        assert!(!may_retire(false, true, true, true, false), "unreadable appid mirror");
        assert!(!may_retire(false, false, true, true, true), "unreadable package map");
        assert!(!may_retire(false, true, false, true, true), "unreadable uidhide.conf");
        assert!(!may_retire(true, true, true, true, true), "the early pass cannot resolve");

        for (i, bad) in [1usize, 2, 3, 4].into_iter().enumerate() {
            let mut f = [true; 4];
            f[bad - 1] = false;
            assert!(
                !may_retire(false, f[0], f[1], f[2], f[3]),
                "input {i} unknown still allowed a retire"
            );
        }
    }

    #[test]
    fn isolated_mode_words_and_numbers_both_parse() {
        assert_eq!(parse_isolated_mode("both"), Some(3));
        assert_eq!(parse_isolated_mode("APPZYGOTE"), Some(1));
        assert_eq!(parse_isolated_mode("platform"), Some(2));
        assert_eq!(parse_isolated_mode(" off "), Some(0));
        assert_eq!(parse_isolated_mode("2"), Some(2));
        assert_eq!(parse_isolated_mode("sometimes"), None);
    }

    #[test]
    fn every_mode_the_help_offers_is_a_mode_the_parser_takes() {
        let help = include_str!("mod.rs");
        let line = help
            .lines()
            .find(|l| l.contains("appzygote") && l.contains("omit to print the current setting"))
            .expect("the Isolated help line moved");
        let offered: Vec<&str> = line
            .trim_start_matches("        /// ")
            .split(';')
            .next()
            .unwrap_or("")
            .split('|')
            .map(str::trim)
            .filter(|w| !w.is_empty())
            .collect();
        assert!(offered.len() >= 4, "the help line no longer lists the modes: {line}");
        for w in offered {
            assert!(parse_isolated_mode(w).is_some(), "--help offers '{w}', the parser refuses it");
        }
    }

    #[test]
    fn a_uid_list_row_is_per_appid_and_the_exact_entry_wins() {
        let rows = [(Some(10438), true), (Some(10438), false), (Some(10471), false)];
        let w = list_winners(&rows);
        assert_eq!(w.len(), 2, "one row per appid, not one per hide-list entry");
        assert_eq!(w[&10438], 1, "the exact entry speaks, so its ✕ changes something");
        assert_eq!(w[&10471], 2);

        assert_eq!(list_winners(&[(Some(1), false), (Some(1), true)])[&1], 0);
        assert_eq!(list_winners(&[(Some(1), true), (Some(1), true)])[&1], 0);
        assert!(list_winners(&[(None, true), (None, false)]).is_empty());
    }

    #[test]
    fn unblock_leaves_an_appid_another_surviving_entry_still_hides() {
        let installed = vec![
            ("com.x.detector".to_string(), 10500),
            ("com.other.app".to_string(), 10600),
            ("com.otherx.sys".to_string(), 1000),
        ];
        let e = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<String>>();

        assert_eq!(
            still_covered_by(&e(&["10500", "com.other*"]), &installed, 10500).as_deref(),
            Some("10500"),
            "a numeric entry for the same appid survives the package entry's removal"
        );
        assert_eq!(
            still_covered_by(&e(&["1010500"]), &installed, 10500).as_deref(),
            Some("1010500"),
            "a secondary user's uid is the same appid"
        );
        assert_eq!(
            still_covered_by(&e(&["com.x.*"]), &installed, 10500).as_deref(),
            Some("com.x.*"),
            "a glob that still matches the package keeps it hidden"
        );
        assert_eq!(
            still_covered_by(&e(&["com.otherx*"]), &installed, 1000),
            None,
            "a glob hit below the app range is never applied, so it covers nothing"
        );
        assert_eq!(still_covered_by(&e(&["com.other*"]), &installed, 10500), None);
        assert_eq!(still_covered_by(&[], &installed, 10500), None);
    }

    /// The WebUI offers Undo unless `uid unblock` says the entry was not there.
    #[test]
    fn every_unblock_line_says_whether_an_entry_was_removed() {
        const ABSENT: &str = "was not in the hide list";
        assert!(include_str!("../../module/webroot/js/50-apps.js")
            .contains(&format!("if (/\\b{ABSENT}\\b/.test(")));
        let apps = [("com.x.a".to_string(), 10_101), ("com.x.b".to_string(), 10_102)];
        let by = |_| Some("*.y".to_string());
        let mut lines = vec![
            (glob_absent_message("com.x.*"), false),
            (glob_unchecked_message("com.x.*"), true),
            (glob_unblock_message("com.x.*", &[], &[], |_| None), true),
            (glob_unblock_message("com.x.*", &apps, &[], |_| None), true),
            (glob_unblock_message("com.x.*", &apps, &[10_101], by), true),
            (glob_unblock_message("com.x.*", &apps, &[10_101], |_| None), true),
            (glob_unblock_message("com.x.*", &apps, &[10_101, 10_102], by), true),
        ];
        for existed in [true, false] {
            lines.push((covered_message("com.a", 10_123, existed, "*.y"), existed));
            for uid in [Some(10_123), None] {
                for unhid in [true, false] {
                    lines.push((unblock_message("com.a", uid, existed, unhid), existed));
                }
            }
        }
        for (line, removed) in lines {
            assert_eq!(!line.contains(ABSENT), removed, "{line}");
        }
    }

    #[test]
    fn unblock_reports_both_halves_of_what_it_did() {
        let listed_and_hiding = unblock_message("com.a", Some(10123), true, true);
        let listed_only = unblock_message("com.a", Some(10123), true, false);
        let hiding_only = unblock_message("com.a", Some(10123), false, true);
        let neither = unblock_message("com.a", Some(10123), false, false);

        assert!(listed_and_hiding.contains("unhidden"));
        assert!(
            !listed_only.contains("unhidden"),
            "nothing was unhidden here: {listed_only}"
        );
        assert!(listed_only.contains("removed"));
        assert!(
            hiding_only.contains("not in the hide list"),
            "an appid hidden but never listed must say so: {hiding_only}"
        );
        assert!(
            !neither.contains("removed") && !neither.contains("unhidden"),
            "unblocking something that was neither listed nor hidden must not \
             claim either: {neither}"
        );

        let gone_unlisted = unblock_message("com.a", None, false, false);
        assert!(
            !gone_unlisted.contains("removed") && !gone_unlisted.contains("unhidden"),
            "{gone_unlisted}"
        );
        assert!(unblock_message("com.a", None, true, false).contains("removed"));

        let all = [
            listed_and_hiding, listed_only, hiding_only, neither, gone_unlisted,
            unblock_message("com.a", None, true, false),
            unblock_message("com.a", None, true, true),
            unblock_message("com.a", None, false, true),
        ];
        let mut seen: Vec<&str> = all.iter().map(String::as_str).collect();
        seen.sort_unstable();
        let before = seen.len();
        seen.dedup();
        assert_eq!(before, seen.len(), "two states produce the same sentence");
    }
}
