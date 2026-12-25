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

fn boot_id() -> String {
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
    if log.exists() {
        if let Err(e) = std::fs::rename(&log, dir.join("incident.prev")) {
            bail!("could not move incident.log to incident.prev ({e}); the guard is still parked");
        }
    }
    clear_park("guard re-armed - reboot to re-enable the Suite.")
}

fn clear_park(said: &str) -> Result<()> {
    let dir = Path::new(NMDIR);
    for name in ["disabled", PAUSE_NEXT, "bootcount"] {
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
    fn a_field_prefix_does_not_match_a_longer_key() {
        assert_eq!(incident_field("reasons=x\nreason=y\n", "reason"), Some("y"));
    }
}
