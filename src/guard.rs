//! The bootloop guard as the CLI sees it: why the Suite is parked, and re-arming it.
//! lib.sh owns the counting and the parking; this only reads its files and clears them.

use anyhow::{bail, Result};
use std::path::Path;

const NMDIR: &str = "/data/adb/nomount";

/// Exit code of a serving verb refused because the Suite is parked.
pub const PARKED_EXIT: i32 = 5;

fn incident_field<'a>(incident: &'a str, key: &str) -> Option<&'a str> {
    incident
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// First word of a marker `guard pause` wrote. The guard's own is empty, and so is one made by
/// hand with touch, so an old incident.log is never read as the reason for a pause.
const PAUSED: &str = "paused";
const PAUSED_WHY: &str = "paused by you";
/// A pause waiting for the reboot. lib.sh's nm_pause_take turns it into `disabled` before
/// anything loads; until then the Suite runs as usual.
const PAUSE_NEXT: &str = "pause-next";

fn is_pause(marker: &str) -> bool {
    marker.split_whitespace().next() == Some(PAUSED)
}

pub fn is_paused() -> bool {
    read("disabled").is_some_and(|m| is_pause(&m))
}

fn pause_pending() -> bool {
    Path::new(NMDIR).join(PAUSE_NEXT).exists()
}

/// Why nothing is injected, for a Suite that has the marker.
pub fn why_parked() -> String {
    if is_paused() {
        PAUSED_WHY.to_string()
    } else {
        park_reason(read_incident().as_deref())
    }
}

pub(crate) fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_string()
}

/// What the incident says caused the park, in one sentence.
fn park_reason(incident: Option<&str>) -> String {
    match incident.and_then(|i| incident_field(i, "reason")) {
        Some(r) => r.to_string(),
        None if incident.is_some() => "the incident record names no reason".to_string(),
        None => "no incident record (parked by hand, or the record was deleted)".to_string(),
    }
}

pub fn refusal_now() -> String {
    if is_paused() {
        return format!(
            "you paused the Suite ({}). Run `nomount guard resume` and reboot to undo it.",
            crate::mount::DISABLED_MARKER
        );
    }
    refusal(read_incident().as_deref())
}

fn refusal(incident: Option<&str>) -> String {
    let hint = incident
        .and_then(|i| incident_field(i, "hint"))
        .map(|h| format!(" Hint: {h}."))
        .unwrap_or_default();
    format!(
        "the bootloop guard has parked the Suite ({}), so nothing is being injected. Why: {}.{hint} \
         `nomount guard status` and `nomount check` say more; once you know the cause, run \
         `nomount guard rearm` and reboot.",
        crate::mount::DISABLED_MARKER,
        park_reason(incident)
    )
}

fn read(name: &str) -> Option<String> {
    std::fs::read_to_string(Path::new(NMDIR).join(name)).ok()
}

fn read_incident() -> Option<String> {
    read("incident.log")
}

fn armed_this_boot() -> Option<bool> {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(read("guard.ts").is_some_and(|g| g.trim() == boot.trim()))
}

pub fn run_status() -> Result<()> {
    let parked = crate::mount::guard_tripped();
    let count = read("bootcount").map(|c| c.trim().to_string()).unwrap_or_else(|| "0".into());
    let paused = is_paused();
    let state = if paused {
        "paused by you: `nomount guard resume` and a reboot undo it"
    } else if parked {
        "parked: nothing is being injected"
    } else {
        match armed_this_boot() {
            Some(true) => "armed",
            Some(false) => "not armed this boot (boot.log says why)",
            None => "unknown (could not read boot_id)",
        }
    };
    println!("guard: {state}");
    if !parked && pause_pending() {
        println!("pauses at the next reboot (`nomount guard resume` cancels it)");
    }
    println!("boot counter: {count} (parks at 3)");
    if !parked && read("probation").is_some() {
        println!("probation: re-armed or installed since the last clean boot, so one failed boot parks it");
    }
    let incident = read_incident();
    if parked && !paused {
        println!("why: {}", park_reason(incident.as_deref()));
    }
    if let Some(i) = incident.as_deref() {
        if !parked || paused {
            println!(
                "last incident: {} ({})",
                park_reason(Some(i)),
                incident_field(i, "when")
                    .map_or("time not recorded", |w| w.split(" epoch=").next().unwrap_or(w))
            );
        }
        for key in ["hint", "since_last_good", "after_park", "zygisk_modules"] {
            if let Some(v) = incident_field(i, key) {
                println!("{key}: {v}");
            }
        }
        println!("record: {NMDIR}/incident.log");
    }
    Ok(())
}

/// The next boot serves nothing. incident.log is the guard's record and stays as it is.
pub fn run_pause() -> Result<()> {
    if is_paused() {
        println!("ok: already paused");
        return Ok(());
    }
    if crate::mount::guard_tripped() {
        bail!("the guard already parked the Suite; `nomount guard status` says why");
    }
    crate::statefile::write_atomic(Path::new(NMDIR).join(PAUSE_NEXT), format!("{PAUSED} boot={}\n", boot_id()))?;
    println!(
        "ok: pauses at the next reboot - after it nothing is served and nothing is hidden. \
         Until then everything works as usual"
    );
    Ok(())
}

pub fn run_resume() -> Result<()> {
    if is_paused() {
        return clear_park("ok: resumed - reboot to serve again.");
    }
    if crate::mount::guard_tripped() {
        bail!("the Suite was parked by the guard, not paused; `nomount guard rearm` re-arms it");
    }
    // Resumed or re-armed earlier in this boot, which had started parked.
    let boot = boot_id();
    let not_served = !boot.is_empty() && read("probation").is_some_and(|p| p.trim() == boot);
    match std::fs::remove_file(Path::new(NMDIR).join(PAUSE_NEXT)) {
        Ok(()) if not_served => println!("ok: resumed - reboot to serve again"),
        Ok(()) => println!("ok: resumed - nothing had stopped yet, no reboot needed"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("ok: not paused"),
        Err(e) => bail!("could not remove {NMDIR}/{PAUSE_NEXT} ({e}); the next reboot still pauses"),
    }
    Ok(())
}

/// Clears the marker and starts a probation: counter 1, so one failed boot parks it again
/// rather than two. A clean boot clears both. The record moves to incident.prev so the next
/// incident cannot overwrite the only copy of this one.
pub fn run_rearm() -> Result<()> {
    if is_paused() {
        return run_resume();
    }
    let dir = Path::new(NMDIR);
    let log = dir.join("incident.log");
    let moved = log.exists();
    if moved {
        if let Err(e) = std::fs::rename(&log, dir.join("incident.prev")) {
            bail!("could not move incident.log to incident.prev ({e}); the guard is still parked");
        }
    }
    let done = clear_park("guard re-armed - reboot to re-enable the Suite.");
    if done.is_err() && moved {
        let _ = std::fs::rename(dir.join("incident.prev"), &log);
    }
    done
}

#[derive(Debug, PartialEq)]
struct Suspect {
    id: String,
    name: String,
    /// "new", or "<old versionCode> -> <new>".
    change: String,
}

/// Why no module is offered: a word for the WebUI, and the sentence.
type NoSuspect = (&'static str, &'static str);

/// The modules an incident points at: new or updated since the last good boot. `name_of` answers
/// for one that is installed and on. None at all when the record points at the Suite or the kernel.
fn suspects_in(
    incident: &str,
    name_of: impl Fn(&str) -> Option<String>,
) -> std::result::Result<Vec<Suspect>, NoSuspect> {
    if incident_field(incident, "reason").is_some_and(|r| r.contains("live load of the engine module")) {
        return Err(("engine", "the phone stopped while the installer loaded the engine module"));
    }
    if incident_field(incident, "crash_in_nomount") == Some("yes") {
        return Err(("crash", "the kernel crashed in the Suite's own engine"));
    }
    let Some(line) = incident_field(incident, "since_last_good") else {
        return Err(("no-good-boot", "no good boot is on record to compare with"));
    };
    let changes: Vec<(&str, &str)> = line.split("; ").filter_map(|c| c.split_once(' ')).collect();
    if changes.iter().any(|(k, _)| *k == "suite") {
        return Err(("suite", "the Suite itself changed since the last good boot"));
    }
    if changes.iter().any(|(k, _)| *k == "kernel") {
        return Err(("kernel", "the kernel changed since the last good boot"));
    }
    let changed: Vec<(&str, &str)> = changes
        .into_iter()
        .filter_map(|(k, c)| Some((k.strip_prefix("module.")?, c)))
        .filter(|(id, c)| *c != "gone" && *id != crate::mount::SELF_ID)
        .collect();
    if changed.is_empty() {
        return Err(("nothing", "no module is new or updated since the last good boot"));
    }
    let found: Vec<Suspect> = changed
        .into_iter()
        .filter_map(|(id, change)| {
            Some(Suspect { id: id.to_string(), name: name_of(id)?, change: change.to_string() })
        })
        .collect();
    if found.is_empty() {
        return Err(("off", "the modules that changed are already off or removed"));
    }
    Ok(found)
}

/// The name of a module that is installed and on.
fn enabled_module(id: &str) -> Option<String> {
    let dir = Path::new(crate::mount::MODULES_DIR).join(id);
    let real = std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir());
    if id.contains('/') || id.starts_with('.') || !real || dir.join("disable").exists() || dir.join("remove").exists() {
        return None;
    }
    let prop = std::fs::read_to_string(dir.join("module.prop")).ok()?;
    let name = prop.lines().find_map(|l| l.strip_prefix("name=")).map(|n| n.replace('\t', " "));
    Some(name.map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).unwrap_or_else(|| id.to_string()))
}

fn suspects_now() -> std::result::Result<Vec<Suspect>, NoSuspect> {
    if !crate::mount::guard_tripped() {
        return Err(("running", "the Suite is not parked"));
    }
    if is_paused() {
        return Err(("paused", PAUSED_WHY));
    }
    let Some(incident) = read_incident() else {
        return Err(("no-record", "there is no record of the failed boots"));
    };
    suspects_in(&incident, enabled_module)
}

/// One line each for the WebUI: `suspect`, id, change, 1 when an update is waiting, name.
pub fn run_suspects() -> Result<()> {
    match suspects_now() {
        Err((word, why)) => println!("none\t{word}\t{why}"),
        Ok(found) => {
            for s in &found {
                let waiting = Path::new("/data/adb/modules_update").join(&s.id).is_dir();
                println!("suspect\t{}\t{}\t{}\t{}", s.id, s.change, u8::from(waiting), s.name);
            }
            let android = read_incident().is_some_and(|i| {
                incident_field(&i, "since_last_good")
                    .is_some_and(|l| l.split("; ").any(|c| c.starts_with("fingerprint ") || c.starts_with("art ")))
            });
            if android {
                println!("android\tAndroid changed too since the last good boot");
            }
        }
    }
    Ok(())
}

/// Turn one suspect off the way a root manager does, then re-arm. The guard stays parked when
/// the module cannot be turned off, and the module stays on when the guard cannot be re-armed.
pub fn run_turn_off(id: &str) -> Result<()> {
    // Two at once would turn two modules off in one try.
    let Some(_lock) = crate::mount::pass_lock() else {
        bail!("another NoMount command is still running; nothing was changed");
    };
    let found = suspects_now().map_err(|(_, why)| anyhow::anyhow!("no module to turn off: {why}"))?;
    let Some(s) = found.iter().find(|s| s.id == id) else {
        bail!("{id} is not one of the modules `nomount guard suspects` lists; nothing was changed");
    };
    let flag = Path::new(crate::mount::MODULES_DIR).join(&s.id).join("disable");
    let made = match std::fs::OpenOptions::new().write(true).create_new(true).open(&flag) {
        Ok(f) => {
            let _ = f.sync_all();
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && flag.exists() => false,
        Err(e) => bail!("could not turn {} off ({e}); the guard is still parked", s.name),
    };
    if let Err(e) = run_rearm() {
        if made {
            let _ = std::fs::remove_file(&flag);
        }
        return Err(e);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(Path::new(NMDIR).join("incident.prev")) {
        use std::io::Write;
        let _ = writeln!(f, "turned_off={}", s.id);
    }
    println!("ok: {} is off. Turn it on again in your root manager's module list.", s.name);
    Ok(())
}

fn clear_park(said: &str) -> Result<()> {
    let dir = Path::new(NMDIR);
    // `disabled` last: until it is gone, a failure leaves the guard parked.
    for name in [PAUSE_NEXT, "guard.done", "bootcount", "disabled"] {
        let p = dir.join(name);
        let gone = match std::fs::symlink_metadata(&p) {
            Err(_) => Ok(()),
            Ok(m) if m.is_dir() => std::fs::remove_dir_all(&p),
            Ok(_) => std::fs::remove_file(&p),
        };
        if let Err(e) = gone {
            bail!("could not remove {} ({e}); the guard is still parked", p.display());
        }
    }
    // After `disabled` is gone, so a failure here leaves an armed guard, only without the
    // shorter fuse. probation holds this boot's id: the WebUI reads it as "reboot pending".
    let probation = crate::statefile::write_atomic(dir.join("bootcount"), b"1\n")
        .and_then(|()| crate::statefile::write_atomic(dir.join("probation"), boot_id()));
    match probation {
        Ok(()) => println!("{said} If that boot fails, the next one parks it again."),
        Err(e) => println!("{said} Could not start the one-boot probation: {e}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_comes_from_the_record() {
        let soft = "when=x\nreason=system_server restarted 3 times before boot completed\nkernel=k\n";
        assert_eq!(park_reason(Some(soft)), "system_server restarted 3 times before boot completed");
        let hard = "reason=the last 2 boots did not finish (boot counter 3, parks at 3)\nbootcount=3 guard_max=3\n";
        assert!(park_reason(Some(hard)).starts_with("the last 2 boots"));
    }

    #[test]
    fn no_record_and_no_reason_are_told_apart() {
        assert!(park_reason(None).starts_with("no incident record"));
        assert!(park_reason(Some("bootcount=3 guard_max=3\n")).contains("names no reason"));
        assert!(park_reason(Some("reason=\n")).contains("names no reason"));
    }

    #[test]
    fn refusal_keeps_the_phrase_the_webui_matches_and_carries_the_hint() {
        let i = "reason=system_server restarted 3 times\nhint=system_server crashed in code another module loaded\n";
        let r = refusal(Some(i));
        assert!(r.contains("the bootloop guard has parked the Suite"));
        assert!(r.contains("Why: system_server restarted 3 times."));
        assert!(r.contains("Hint: system_server crashed in code another module loaded."));
        assert!(!r.contains("three times in a row"));
    }

    #[test]
    fn only_a_pause_marker_reads_as_a_pause() {
        assert!(is_pause("paused boot=ab-1\n") && is_pause("paused\n"));
        for not in ["", "\n", "pausedx boot=1", "1\n"] {
            assert!(!is_pause(not), "{not:?}");
        }
    }

    #[test]
    fn suspects_are_the_modules_that_changed() {
        let on = |id: &str| (id != "gone_now").then(|| format!("Name of {id}"));
        let ids = |line: &str| {
            suspects_in(&format!("reason=the last 2 boots did not finish\nsince_last_good={line}\n"), on)
                .map(|v| v.into_iter().map(|s| (s.id, s.change)).collect::<Vec<_>>())
                .map_err(|(word, _)| word)
        };
        let s = |id: &str, c: &str| (id.to_string(), c.to_string());
        let tail = "; the Suite and kernel are unchanged, so probably not the Suite";
        assert_eq!(ids(&format!("module.a new{tail}")), Ok(vec![s("a", "new")]));
        assert_eq!(
            ids(&format!("module.b.c 1 -> 2; fingerprint x -> y; module.a new; module.z gone{tail}")),
            Ok(vec![s("b.c", "1 -> 2"), s("a", "new")])
        );
        assert_eq!(ids("none"), Err("nothing"));
        assert_eq!(ids(&format!("module.z gone{tail}")), Err("nothing"));
        assert_eq!(ids(&format!("module.gone_now new{tail}")), Err("off"));
        assert_eq!(ids("suite v1 -> v2; module.a new"), Err("suite"));
        assert_eq!(ids("kernel 1 -> 2; module.a new"), Err("kernel"));
        assert_eq!(ids(&format!("module.meta-nomount 1 -> 2{tail}")), Err("nothing"));
    }

    #[test]
    fn no_suspect_when_the_record_points_elsewhere() {
        let word = |i: &str| suspects_in(i, |id| Some(id.to_string())).map_err(|(w, _)| w).err();
        let changed = "since_last_good=module.a new\n";
        assert_eq!(word("reason=x\n"), Some("no-good-boot"));
        assert_eq!(word(&format!("{changed}crash_in_nomount=yes\n")), Some("crash"));
        assert_eq!(
            word(&format!("reason=the installer's live load of the engine module never finished (x)\n{changed}")),
            Some("engine")
        );
        assert_eq!(word(&format!("reason=x\n{changed}")), None);
    }

    #[test]
    fn a_field_prefix_does_not_match_a_longer_key() {
        assert_eq!(incident_field("reasons=x\nreason=y\n", "reason"), Some("y"));
    }
}
