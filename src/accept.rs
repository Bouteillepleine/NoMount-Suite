//! accepted.list: warnings the owner of this phone wants to keep. `nomount accept`.

use anyhow::{bail, Context, Result};

use crate::audit::ACCEPTED_PATH;
use crate::check::slug;

/// The shape every row id has.
fn is_row_id(id: &str) -> bool {
    !id.is_empty()
        && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Whether a line of the file accepts the row `id`. A line can also be a row's name, written by
/// hand, which every row of that name starts with.
fn accepts(line: &str, id: &str) -> bool {
    let l = line.split('#').next().unwrap_or("").trim();
    l == id
        || (!l.is_empty()
            && !is_row_id(l)
            && id.strip_prefix(&slug(l)).is_some_and(|r| r.is_empty() || r.starts_with('-')))
}

/// `raw` with `id` added or taken off, or None when nothing changes. Other lines and the
/// comments stay as they are.
fn edited(raw: &str, id: &str, undo: bool) -> Option<String> {
    if undo {
        let kept: Vec<&str> = raw.lines().filter(|l| !accepts(l, id)).collect();
        return (kept.len() < raw.lines().count())
            .then(|| kept.iter().map(|l| format!("{l}\n")).collect());
    }
    if raw.lines().any(|l| accepts(l, id)) {
        return None;
    }
    let gap = if raw.is_empty() || raw.ends_with('\n') { "" } else { "\n" };
    Some(format!("{raw}{gap}{id}\n"))
}

/// The verdict the saved report gave this row, when it has the row.
fn saved_verdict<'a>(report: &'a str, id: &str) -> Option<&'a str> {
    let row = report.split_once(&format!("{{\"id\":\"{id}\","))?.1;
    row.split_once("\"verdict\":\"")?.1.split('"').next()
}

pub fn run(id: &str, undo: bool) -> Result<()> {
    if !is_row_id(id) {
        bail!("not a row id: it has only letters, digits, dots, dashes and underscores");
    }
    let report = std::fs::read_to_string(crate::check::CACHE).unwrap_or_default();
    if let Some(v) = saved_verdict(&report, id).filter(|v| !undo && *v != "warn") {
        bail!("only a warning can be accepted, and the last check marked {id} as {v}");
    }
    let _pass = crate::mount::edit_lock()?;
    let raw = match std::fs::read_to_string(ACCEPTED_PATH) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("read {ACCEPTED_PATH}")),
    };
    let Some(body) = edited(&raw, id, undo) else {
        println!("ok: nothing to change");
        return Ok(());
    };
    crate::statefile::write_atomic(ACCEPTED_PATH, body)
        .with_context(|| format!("write {ACCEPTED_PATH}"))?;
    if undo {
        println!("ok: {id} is no longer accepted, so the next check shows it again");
    } else {
        println!("ok: {id} is accepted, so the next check no longer counts it");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepting_adds_one_line_and_undo_takes_only_that_line_off() {
        let mine = "# my trades\ntarget-claimed-twice-a-b # both fonts\n\nold-row";
        let id = "needs-magisk-s-mirror-my_mod.x";
        let on = edited(mine, id, false).unwrap();
        assert_eq!(on, format!("{mine}\n{id}\n"));
        assert_eq!(edited(&on, id, false), None, "already there");
        assert_eq!(edited(&on, id, true).unwrap(), format!("{mine}\n"));
        assert_eq!(edited(mine, id, true), None);
        assert_eq!(edited(mine, "target-claimed-twice-a-b", true).unwrap(), "# my trades\n\nold-row\n");
        assert_eq!(edited("", id, false).unwrap(), format!("{id}\n"));
        // A longer id is another row.
        assert_eq!(edited("target-claimed-twice-a-b-c\n", "target-claimed-twice-a-b", true), None);
    }

    #[test]
    fn undo_also_takes_off_a_row_accepted_by_its_name() {
        let by_name = "isolated-process pools\nneeds Magisk's mirror\n";
        let left = edited(by_name, "needs-magisk-s-mirror-sui", true).unwrap();
        assert_eq!(left, "isolated-process pools\n");
        assert_eq!(edited(by_name, "needs-magisk-s-mirrors", true), None);
    }

    #[test]
    fn only_the_shape_of_a_row_id_is_taken() {
        for ok in ["xattr-agrees-with-open", "module-content-not-served-My_mod.2"] {
            assert!(is_row_id(ok), "{ok}");
        }
        for bad in ["", "a b", "a\nb", "a#b", "../x", "a;reboot", "é"] {
            assert!(!is_row_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_saved_report_says_whether_a_row_is_a_warning() {
        use crate::check::{Check, Report, Section, Verdict};
        let row = |id: &str, v| Check::new(Section::Plan, id, "a \"verdict\":\"warn\" name", v, "e");
        let r = Report {
            cache_kept: None,
            ts: 0,
            started_ms: 0,
            sections: vec![Section::Plan],
            engine: None,
            rules: None,
            directories: None,
            facts: Vec::new(),
            checks: vec![row("broken", Verdict::Fail), row("broken-2", Verdict::Warn)],
            accepted: vec![row("mine", Verdict::Warn)],
            accepted_list: Vec::new(),
        };
        let json = r.json();
        assert_eq!(saved_verdict(&json, "broken"), Some("fail"));
        assert_eq!(saved_verdict(&json, "broken-2"), Some("warn"));
        assert_eq!(saved_verdict(&json, "mine"), Some("warn"));
        assert_eq!(saved_verdict(&json, "gone"), None);
    }
}
