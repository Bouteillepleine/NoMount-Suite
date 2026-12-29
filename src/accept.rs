//! accepted.list: warnings the owner of this phone wants to keep. `nomount accept`.

use anyhow::{bail, Context, Result};

use crate::audit::ACCEPTED_PATH;
use crate::json::J;

/// The shape every row id has.
fn is_row_id(id: &str) -> bool {
    !id.is_empty()
        && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

/// A row of the saved report. `name` is as the JSON has it, quotes included.
struct Saved<'a> {
    id: &'a str,
    name: &'a str,
    verdict: &'a str,
}

fn saved_rows(report: &str) -> impl Iterator<Item = Saved<'_>> {
    report.split("{\"id\":\"").skip(1).filter_map(|r| {
        let (id, r) = r.split_once("\",\"name\":")?;
        let (name, r) = r.split_once(",\"section\":")?;
        let verdict = r.split_once("\"verdict\":\"")?.1.split('"').next()?;
        Some(Saved { id, name, verdict })
    })
}

/// `raw` with `id` added or taken off, or None when nothing changes. Other lines and the
/// comments stay as they are. A line can also hold a row's name, which accepts every row of
/// that name: taking one row off writes the ids of the others back.
fn edited(raw: &str, id: &str, report: &str, undo: bool) -> Option<String> {
    let key = |l: &str| l.split('#').next().unwrap_or("").trim().to_string();
    let name = saved_rows(report).find(|r| r.id == id).map(|r| r.name);
    let by_name = |l: &str| name.is_some_and(|n| J::s(key(l)).render() == n);
    let mine = |l: &str| key(l) == id || by_name(l);
    if raw.lines().any(mine) != undo {
        return None;
    }
    if !undo {
        let gap = if raw.is_empty() || raw.ends_with('\n') { "" } else { "\n" };
        return Some(format!("{raw}{gap}{id}\n"));
    }
    let mut kept: Vec<&str> = raw.lines().filter(|l| !mine(l)).collect();
    if raw.lines().any(by_name) {
        for r in saved_rows(report) {
            let same = Some(r.name) == name && r.verdict == "warn" && r.id != id;
            if same && !kept.iter().any(|l| key(l) == r.id) {
                kept.push(r.id);
            }
        }
    }
    Some(kept.iter().map(|l| format!("{l}\n")).collect())
}

/// The saved verdict that rules out an accept. Any other can be older than the warning just
/// shown: a plain `nomount check` saves nothing.
fn refused<'a>(report: &'a str, id: &str) -> Option<&'a str> {
    saved_rows(report).find(|r| r.id == id).map(|r| r.verdict).filter(|v| matches!(*v, "fail" | "reboot"))
}

/// Whether the saved report has this row as a warning, accepted or not.
pub(crate) fn is_saved_warning(report: &str, id: &str) -> bool {
    saved_rows(report).any(|r| r.id == id && r.verdict == "warn")
}

/// A line that can be this row's name, when the saved report does not have the row to tell.
fn unclear<'a>(raw: &'a str, id: &str, report: &str) -> Option<&'a str> {
    if saved_rows(report).any(|r| r.id == id) {
        return None;
    }
    raw.lines().map(|l| l.split('#').next().unwrap_or("").trim()).find(|l| {
        let rest = id.strip_prefix(&crate::check::slug(l));
        !l.is_empty() && *l != id && !is_row_id(l) && rest.is_some_and(|r| r.is_empty() || r.starts_with('-'))
    })
}

pub fn run(id: &str, undo: bool) -> Result<()> {
    if !is_row_id(id) {
        bail!("not a row id: it has only letters, digits and . - _ +");
    }
    let report = std::fs::read_to_string(crate::check::CACHE).unwrap_or_default();
    if let Some(v) = refused(&report, id).filter(|_| !undo) {
        bail!("only a warning can be accepted, and the last check marked {id} as {v}");
    }
    let _pass = crate::mount::edit_lock()?;
    let raw = match std::fs::read_to_string(ACCEPTED_PATH) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("read {ACCEPTED_PATH}")),
    };
    let Some(body) = edited(&raw, id, &report, undo) else {
        if let Some(l) = unclear(&raw, id, &report).filter(|_| undo) {
            bail!("the last saved check does not have {id}, so the line '{l}' in {ACCEPTED_PATH} was left as it is. Run `nomount check --write`, then undo again");
        }
        println!("ok: nothing to change");
        return Ok(());
    };
    crate::statefile::write_atomic(ACCEPTED_PATH, body)
        .with_context(|| format!("write {ACCEPTED_PATH}"))?;
    if let Some(l) = unclear(&raw, id, &report).filter(|_| undo) {
        println!("ok: the line {id} is gone, but '{l}' in {ACCEPTED_PATH} can still accept this row. Run `nomount check --write`, then undo again");
    } else if undo {
        println!("ok: {id} is no longer accepted, so the next check shows it again");
    } else {
        println!("ok: {id} is accepted, so the next check no longer counts it");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::{Check, Report, Section, Verdict};

    #[test]
    fn accepting_adds_one_line_and_undo_takes_only_that_line_off() {
        let mine = "# my trades\ntarget-claimed-twice-a-b # both fonts\n\nold-row";
        let id = "needs-magisk-s-mirror-my_mod.x";
        let on = edited(mine, id, "", false).unwrap();
        assert_eq!(on, format!("{mine}\n{id}\n"));
        assert_eq!(edited(&on, id, "", false), None, "already there");
        assert_eq!(edited(&on, id, "", true).unwrap(), format!("{mine}\n"));
        assert_eq!(edited(mine, id, "", true), None);
        assert_eq!(edited(mine, "target-claimed-twice-a-b", "", true).unwrap(), "# my trades\n\nold-row\n");
        assert_eq!(edited("", id, "", false).unwrap(), format!("{id}\n"));
        // A longer id is another row.
        assert_eq!(edited("target-claimed-twice-a-b-c\n", "target-claimed-twice-a-b", "", true), None);
    }

    const MIRROR: &str = "needs Magisk's mirror";

    fn mirror_rows() -> String {
        let row = |id: &str, name: &str, v| Check::new(Section::Plan, id, name, v, "e").json().render();
        format!(
            "{{\"checks\":[{},{}],\"accepted_rows\":[{},{},{}]}}",
            row("needs-magisk-s-mirror-new", MIRROR, Verdict::Warn),
            row("needs-magisk-s-mirror-gone", MIRROR, Verdict::Note),
            row("needs-magisk-s-mirror-sui", MIRROR, Verdict::Warn),
            row("needs-magisk-s-mirror-foo", MIRROR, Verdict::Warn),
            row("other", "a \"quoted\" name", Verdict::Warn),
        )
    }

    #[test]
    fn undo_of_a_row_accepted_by_its_name_keeps_the_others_of_that_name() {
        let r = mirror_rows();
        let undo = |raw: &str, id: &str| edited(raw, id, &r, true);
        let raw = format!("isolated-process pools\n{MIRROR} # both\nneeds-magisk-s-mirror-foo\n");
        assert_eq!(
            undo(&raw, "needs-magisk-s-mirror-sui").unwrap(),
            "isolated-process pools\nneeds-magisk-s-mirror-foo\nneeds-magisk-s-mirror-new\n"
        );
        assert_eq!(undo("a \"quoted\" name\nx\n", "other").unwrap(), "x\n");
        assert_eq!(undo("needs-magisk-s-mirror-foo\n", "needs-magisk-s-mirror-sui"), None);
    }

    #[test]
    fn only_a_line_the_check_reads_as_this_row_counts_as_accepted() {
        let r = mirror_rows();
        let id = "needs-magisk-s-mirror-sui";
        assert_eq!(edited(&format!("{MIRROR}\n"), id, &r, false), None, "the whole name");
        for line in ["needs Magisk", "needs magisk's mirror"] {
            assert_eq!(edited(&format!("{line}\n"), id, &r, false).unwrap(), format!("{line}\n{id}\n"));
            assert_eq!(edited(&format!("{line}\n"), id, &r, true), None, "{line}");
        }
    }

    #[test]
    fn a_name_line_is_not_passed_over_in_silence_when_the_report_lacks_the_row() {
        let id = "needs-magisk-s-mirror-sui";
        let raw = format!("other-row\n{MIRROR} # both\n");
        assert_eq!(edited(&raw, id, "", true), None);
        assert_eq!(unclear(&raw, id, ""), Some(MIRROR));
        assert_eq!(unclear(&raw, id, &mirror_rows()), None, "the report has the row");
        assert_eq!(unclear("other-row\n# needs Magisk's mirror\n", id, ""), None);
        assert_eq!(unclear("needs Magisk's mirrors\n", id, ""), None);
    }

    #[test]
    fn only_the_shape_of_a_row_id_is_taken() {
        for ok in ["xattr-agrees-with-open", "module-content-not-served-My_mod.2", "target-claimed-twice-a+b"] {
            assert!(is_row_id(ok), "{ok}");
        }
        for bad in ["", "a b", "a\nb", "a#b", "../x", "a;reboot", "é"] {
            assert!(!is_row_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_saved_report_says_whether_a_row_is_a_warning() {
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
        let saved_verdict = |r, id: &str| saved_rows(r).find(|x| x.id == id).map(|x| x.verdict);
        assert_eq!(saved_verdict(&json, "broken"), Some("fail"));
        assert_eq!(saved_verdict(&json, "broken-2"), Some("warn"));
        assert_eq!(saved_verdict(&json, "mine"), Some("warn"));
        assert_eq!(saved_verdict(&json, "gone"), None);
    }

    #[test]
    fn only_a_saved_fail_or_reboot_refuses_an_accept() {
        use Verdict::*;
        let json = |v| format!("[{}]", Check::new(Section::Device, "a", "a", v, "e").json().render());
        for v in [Fail, Reboot] {
            assert_eq!(refused(&json(v), "a"), Some(v.slug()));
        }
        for v in [Warn, Pass, Unmeasured, NotApplicable, Note] {
            assert_eq!(refused(&json(v), "a"), None, "{v:?}: a later check can have shown a warning");
        }
        assert_eq!(refused("", "a"), None);
    }
}
