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

/// What the incident says caused the park, in one sentence.
pub fn park_reason(incident: Option<&str>) -> String {
    match incident.and_then(|i| incident_field(i, "reason")) {
        Some(r) => r.to_string(),
        None if incident.is_some() => "the incident record names no reason".to_string(),
        None => "no incident record (parked by hand, or the record was deleted)".to_string(),
    }
}

pub fn refusal(incident: Option<&str>) -> String {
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

pub fn read_incident() -> Option<String> {
    read("incident.log")
}

fn armed_this_boot() -> Option<bool> {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(read("guard.ts").is_some_and(|g| g.trim() == boot.trim()))
}

pub fn run_status() -> Result<()> {
    let parked = crate::mount::guard_tripped();
    let count = read("bootcount").map(|c| c.trim().to_string()).unwrap_or_else(|| "0".into());
    let state = if parked {
        "parked: nothing is being injected"
    } else {
        match armed_this_boot() {
            Some(true) => "armed",
            Some(false) => "not armed this boot (boot.log says why)",
            None => "unknown (could not read boot_id)",
        }
    };
    println!("guard: {state}");
    println!("boot counter: {count} (parks at 3)");
    if !parked && read("probation").is_some() {
        println!("probation: re-armed or installed since the last clean boot, so one failed boot parks it");
    }
    let incident = read_incident();
    if parked {
        println!("why: {}", park_reason(incident.as_deref()));
    }
    if let Some(i) = incident.as_deref() {
        if !parked {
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

/// Clears the marker and starts a probation: counter 1, so one failed boot parks it again
/// rather than two. A clean boot clears both. The record moves to incident.prev so the next
/// incident cannot overwrite the only copy of this one.
pub fn run_rearm() -> Result<()> {
    let dir = Path::new(NMDIR);
    let log = dir.join("incident.log");
    if log.exists() {
        if let Err(e) = std::fs::rename(&log, dir.join("incident.prev")) {
            bail!("could not move incident.log to incident.prev ({e}); the guard is still parked");
        }
    }
    for name in ["disabled", "disabled.once", "bootcount"] {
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
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
    let probation = crate::statefile::write_atomic(dir.join("bootcount"), b"1\n")
        .and_then(|()| crate::statefile::write_atomic(dir.join("probation"), boot_id.trim().as_bytes()));
    match probation {
        Ok(()) => println!(
            "guard re-armed - reboot to re-enable the Suite. If that boot fails, the next one parks it again."
        ),
        Err(e) => println!(
            "guard re-armed - reboot to re-enable the Suite (could not start the one-boot probation: {e})"
        ),
    }
    Ok(())
}

const KEY_VOLUMEUP: usize = 115;

/// Whether Volume Up is down right now. EVIOCGKEY reads each input device's key state
/// directly, so there is no event to wait for.
pub fn volume_up_held() -> bool {
    let Ok(dir) = std::fs::read_dir("/dev/input") else {
        return false;
    };
    dir.flatten().any(|e| {
        e.file_name().to_str().is_some_and(|n| n.starts_with("event")) && key_down(&e.path(), KEY_VOLUMEUP)
    })
}

/// EVIOCGKEY(len): _IOC(_IOC_READ, 'E', 0x18, len).
fn eviocgkey(len: usize) -> u32 {
    (2 << 30) | ((len as u32) << 16) | (u32::from(b'E') << 8) | 0x18
}

fn key_down(path: &Path, key: usize) -> bool {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(f) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path) else {
        return false;
    };
    // KEY_MAX is 0x2ff: 768 bits.
    let mut bits = [0u8; 96];
    let n = unsafe { libc::ioctl(f.as_raw_fd(), eviocgkey(bits.len()) as _, bits.as_mut_ptr()) };
    n > 0 && key / 8 < n as usize && bits[key / 8] & (1 << (key % 8)) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eviocgkey_matches_the_kernel_header() {
        assert_eq!(eviocgkey(96), 0x8060_4518);
    }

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
    fn a_field_prefix_does_not_match_a_longer_key() {
        assert_eq!(incident_field("reasons=x\nreason=y\n", "reason"), Some("y"));
    }
}
