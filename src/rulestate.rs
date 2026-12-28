//! The backing identity of every injected rule, as last applied.
//!
//! A rule names a source PATH, but the engine pins the file behind it. ksud's
//! hot install (`MODULE_HOT_INSTALL_REQUEST`, upstream 200818ca) renames the
//! whole module dir into `/data/adb/ksu/hot_install_trash` and drops the new one
//! in its place, so every source path still reads the same while the files are
//! new. A reload comparing paths therefore finds nothing to do, and the engine
//! keeps serving the replaced version -- with `nm list` naming the live path --
//! until the next boot. Measured on OP15: a hot-updated module kept serving its
//! previous version's bytes through `+0 ~0 -0 rules`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

const STATE: &str = "/data/adb/nomount/rulestate.list";

/// dev:ino of what a source resolves to. A missing source is None, which never
/// matches a record, so the rule re-applies once the file is back.
pub(crate) fn identity(source: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(source).ok()?;
    Some(format!("{}:{}", m.dev(), m.ino()))
}

/// What each target was last served from.
pub fn read() -> HashMap<PathBuf, String> {
    let Ok(txt) = fs::read_to_string(STATE) else { return HashMap::new() };
    txt.lines()
        .filter_map(|l| {
            let (t, id) = l.split_once('\t')?;
            Some((PathBuf::from(t), id.to_string()))
        })
        .collect()
}

/// Is the engine serving a file other than the one `source` names now?
///
/// An unrecorded target is never stale: the first pass after an upgrade adopts
/// what is live instead of re-adding every rule.
pub fn is_stale(previous: &HashMap<PathBuf, String>, target: &Path, source: &Path) -> bool {
    let Some(prev) = previous.get(target) else { return false };
    identity(source).is_some_and(|now| now != *prev)
}

/// Record what the engine is serving now. Replaces the file: a target no longer
/// served has no identity worth keeping.
pub fn write(served: &[(PathBuf, PathBuf)]) {
    write_keeping(served, &HashMap::new(), &[]);
}

/// As `write`, but carries forward the recorded identity of targets this pass did
/// not re-apply.
///
/// A pass that fails to re-apply a rule leaves the engine serving whatever it
/// served before. Deriving the file from the applied set alone dropped that
/// target's row, and `is_stale` reads an unrecorded target as fresh BY DESIGN --
/// so one transient failure became a permanent silent stale-serve that no later
/// reload could see.
///
/// What is kept is the PREVIOUS identity, never the source's identity now: what
/// the engine serves did not change just because the file behind the path did.
/// Recording the new one would be the same bug with extra steps.
pub fn write_keeping(
    served: &[(PathBuf, PathBuf)],
    previous: &HashMap<PathBuf, String>,
    keep: &[PathBuf],
) {
    let body = rows(served, previous, keep);
    if let Err(e) = crate::statefile::write_atomic(STATE, body.join("\n")) {
        eprintln!("nomount: could not write {STATE}: {e} - a hot-swapped module may serve stale bytes until the next boot");
    }
}

/// Absorb put these rules on, each with the identity it serves. A target the plan serves too
/// keeps its row, now naming that file; one without a row gets none, since a row says the plan
/// serves it.
pub fn replaced(by: &[(PathBuf, String)]) {
    let mut now = read();
    let before = now.clone();
    adopt(&mut now, by);
    if now == before {
        return;
    }
    let keep: Vec<PathBuf> = now.keys().cloned().collect();
    write_keeping(&[], &now, &keep);
}

pub(crate) fn adopt(now: &mut HashMap<PathBuf, String>, by: &[(PathBuf, String)]) {
    for (t, id) in by {
        if let Some(row) = now.get_mut(t) {
            row.clone_from(id);
        }
    }
}

fn rows(
    served: &[(PathBuf, PathBuf)],
    previous: &HashMap<PathBuf, String>,
    keep: &[PathBuf],
) -> Vec<String> {
    let mut body: Vec<String> = served
        .iter()
        // A source that cannot be read now has not changed what the engine serves.
        .filter_map(|(t, s)| {
            let id = identity(s).or_else(|| previous.get(t).cloned())?;
            Some(format!("{}\t{}", t.display(), id))
        })
        .collect();
    for t in keep {
        if served.iter().any(|(st, _)| st == t) {
            continue;
        }
        if let Some(prev) = previous.get(t) {
            body.push(format!("{}\t{}", t.display(), prev));
        }
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir() -> PathBuf {
        let p = std::env::temp_dir()
            .join(format!("nm-rulestate-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn a_source_that_cannot_be_read_keeps_what_was_recorded() {
        let gone = tempdir().join("gone");
        let prev = HashMap::from([(PathBuf::from("/system/a"), "1:2".to_string())]);
        assert_eq!(rows(&[("/system/a".into(), gone.clone())], &prev, &[]), ["/system/a\t1:2"]);
        assert!(rows(&[("/system/b".into(), gone)], &prev, &[]).is_empty());
    }

    /// The hot-install shape: same path, different file behind it.
    #[test]
    fn a_replaced_source_is_stale_though_its_path_is_unchanged() {
        let d = tempdir();
        let src = d.join("file");
        fs::write(&src, b"v1").unwrap();
        let target = PathBuf::from("/system/etc/x");
        let recorded: HashMap<PathBuf, String> =
            [(target.clone(), identity(&src).unwrap())].into_iter().collect();
        assert!(!is_stale(&recorded, &target, &src));

        // Rename-in-place, as ksud's hot install does to the whole module dir.
        let other = d.join("file.new");
        fs::write(&other, b"v2").unwrap();
        fs::rename(&other, &src).unwrap();
        assert!(is_stale(&recorded, &target, &src));
    }

    #[test]
    fn a_file_absorb_put_on_a_planned_target_is_not_stale() {
        let d = tempdir();
        let (base, newer) = (d.join("base"), d.join("newer"));
        fs::write(&base, b"base").unwrap();
        fs::write(&newer, b"newer").unwrap();
        let t = PathBuf::from("/system/etc/x");
        let mut rec = HashMap::from([(t.clone(), identity(&base).unwrap())]);
        assert!(is_stale(&rec, &t, &newer));
        let id = identity(&newer).unwrap();
        adopt(&mut rec, &[(t.clone(), id.clone()), ("/system/etc/y".into(), id)]);
        assert!(!is_stale(&rec, &t, &newer));
        assert_eq!(rec.len(), 1, "a target the plan does not serve gets no row");
    }

    #[test]
    fn an_unrecorded_target_is_never_stale() {
        let d = tempdir();
        let src = d.join("file");
        fs::write(&src, b"v1").unwrap();
        assert!(!is_stale(&HashMap::new(), Path::new("/system/etc/x"), &src));
    }
}
