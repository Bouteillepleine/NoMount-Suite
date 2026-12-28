
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const CACHE_DIR: &str = "/data/system/package_cache";
const STATE: &str = "/data/adb/nomount/apkstate.list";
const PENDING: &str = "/data/adb/nomount/pm-reboot.list";
pub(crate) const DECLARED: &str = "/data/adb/nomount/public.txt";

const ROM_ROOTS: &[&str] = &[
    "/system/", "/system_ext/", "/product/", "/vendor/", "/odm/", "/my_product/", "/my_region/",
    "/my_stock/", "/my_company/", "/my_carrier/", "/my_engineering/", "/my_heytap/", "/my_preload/",
];

pub const ROM_PARTITIONS: &[&str] = &[
    "system", "system_ext", "product", "vendor", "odm",
    "my_product", "my_region", "my_stock", "my_company", "my_carrier", "my_engineering",
    "my_heytap", "my_preload", "my_bigball", "my_manifest", "my_reserve",
];

const PM_SCAN_DIRS: &[&str] = &["app", "priv-app", "overlay", "app-ext", "priv-app-ext"];

/// Dirs zygote maps files from before it forks an app. A hidden app inherits the module's
/// mapping of a replacement there, so serving it stock by path contradicts its own maps.
const ZYGOTE_DIRS: &[&str] = &["fonts", "framework"];

/// On components, so `//system/fonts` and `/./system/fonts` match like `/system/fonts`.
fn rom_dir_in(target: &Path, dirs: &[&str]) -> bool {
    use std::path::Component;
    let mut c = target.components();
    if c.next() != Some(Component::RootDir) || c.clone().any(|p| p == Component::ParentDir) {
        return false;
    }
    fn name(p: Option<Component<'_>>) -> Option<&str> {
        match p {
            Some(Component::Normal(n)) => n.to_str(),
            _ => None,
        }
    }
    name(c.next()).is_some_and(|r| ROM_ROOTS.iter().any(|x| x.trim_matches('/') == r))
        && name(c.next()).is_some_and(|d| dirs.contains(&d))
}

pub fn is_pm_published(target: &Path) -> bool {
    rom_dir_in(target, PM_SCAN_DIRS)
}


/// One absolute path per line, `#` starts a comment.
fn parse_declared(body: &str) -> HashSet<String> {
    body.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|p| p.starts_with('/'))
        .map(str::to_owned)
        .collect()
}

/// Paths declared as must-stay-visible in `public.txt`.
///
/// Read once. A missing file is the normal case and means nothing is declared;
/// a file that exists but will not read is reported, because quietly treating a
/// declared path as hideable is the one outcome this list exists to prevent.
fn declared_public() -> &'static HashSet<String> {
    static SET: OnceLock<HashSet<String>> = OnceLock::new();
    SET.get_or_init(|| match fs::read_to_string(DECLARED) {
        Ok(body) => parse_declared(&body),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashSet::new(),
        Err(e) => {
            eprintln!(
                "nomount: {DECLARED} exists but will not read ({e}) - every path it names is \
                 treated as hideable this pass, which is the inconsistency it exists to prevent"
            );
            HashSet::new()
        }
    })
}

/// Must this target stay visible to every uid, hidden app or not?
///
/// `is_pm_published()` answers it structurally: the PackageManager advertises
/// everything under app/priv-app/overlay, so denying one of those to an app that
/// was told it exists is an inconsistency no stock device produces, and RASP code
/// walking the package list crashes on it.
///
/// A library a Zygisk loader has already mapped into the app is in exactly that
/// position -- `/proc/self/maps` names it, so the app has been told it exists --
/// but it lives under lib64/, which no structural rule reaches. Hence the
/// declared half: same question, same answer, one more way to say it.
///
/// A file under ZYGOTE_DIRS that replaces a stock one is public too. An added file there
/// is not one zygote was built to map, so it stays hidden unless declared. `stock` says
/// which it is, `None` when that is unknown, and is asked only for such a target.
pub fn is_public(target: &Path, stock: impl FnOnce() -> Option<bool>) -> bool {
    public_given(target, declared_public(), stock)
}

fn public_given(
    target: &Path,
    declared: &HashSet<String>,
    stock: impl FnOnce() -> Option<bool>,
) -> bool {
    if is_pm_published(target) || target.to_str().is_some_and(|s| declared.contains(s)) {
        return true;
    }
    rom_dir_in(target, ZYGOTE_DIRS) && stock() == Some(true)
}

/// A stock font or framework file: public by default from engine 1.36.15 on.
pub fn in_zygote_dir(target: &Path) -> bool {
    rom_dir_in(target, ZYGOTE_DIRS)
}

const APPLIED: &str = "/data/adb/nomount/public.applied";

/// public.txt as the last mount or reload pass applied it. The engine drops the flag on a
/// rule that replaces a stock file outside the PackageManager dirs, so reload compares the
/// declaration rather than the live flag.
pub fn applied_public() -> Option<HashSet<String>> {
    fs::read_to_string(APPLIED).ok().map(|b| parse_declared(&b))
}

/// Was this target added to or taken off public.txt since the last pass? No record is no.
pub fn public_changed(applied: Option<&HashSet<String>>, target: &Path) -> bool {
    declaration_changed(applied, declared_public(), target)
}

fn declaration_changed(applied: Option<&HashSet<String>>, now: &HashSet<String>, t: &Path) -> bool {
    let (Some(a), Some(s)) = (applied, t.to_str()) else { return false };
    a.contains(s) != now.contains(s)
}

/// Record what this pass applied. A target it did not re-apply keeps its old declaration,
/// so the next reload still sees the edit.
pub fn record_applied_public(applied: Option<&HashSet<String>>, held: &[PathBuf]) {
    if let Err(e) = crate::statefile::write_atomic(APPLIED, applied_body(applied, declared_public(), held)) {
        eprintln!("nomount: could not record which public.txt entries were applied: {e:#}");
    }
}

fn applied_body(applied: Option<&HashSet<String>>, now: &HashSet<String>, held: &[PathBuf]) -> String {
    let mut set = now.clone();
    for s in held.iter().filter_map(|t| t.to_str()) {
        match applied {
            Some(a) if a.contains(s) => set.insert(s.to_string()),
            _ => set.remove(s),
        };
    }
    let mut rows: Vec<String> = set.into_iter().collect();
    rows.sort();
    let mut body = String::from("# public.txt as the last pass applied it\n");
    for r in rows {
        body.push_str(&r);
        body.push('\n');
    }
    body
}

pub fn is_rom_apk(target: &Path) -> bool {
    target.extension().is_some_and(|e| e == "apk") && is_pm_published(target)
}

fn cache_keys(target: &Path) -> Vec<String> {
    let mut keys = Vec::new();
    if let Some(file) = target.file_name() {
        keys.push(format!("{}-", file.to_string_lossy()));
    }
    let Some(dir) = target.parent() else { return keys };
    let apks = fs::read_dir(dir).ok().map(|rd| {
        rd.filter_map(Result::ok)
            .filter(|e| e.path().extension().is_some_and(|x| x == "apk"))
            .count()
    });
    if apks == Some(1) {
        if let Some(name) = dir.file_name() {
            keys.push(format!("{}-", name.to_string_lossy()));
        }
    }
    keys
}

/// True when `cache_keys` could not derive the directory (package) key, because the
/// APK does not sit alone in its directory. AOSP caches a split package under the
/// container's name, so for those a zero-match sweep has not proven anything.
fn dir_key_withheld(target: &Path) -> bool {
    let Some(dir) = target.parent() else { return false };
    let apks = fs::read_dir(dir).ok().map(|rd| {
        rd.filter_map(Result::ok)
            .filter(|e| e.path().extension().is_some_and(|x| x == "apk"))
            .count()
    });
    apks != Some(1)
}

fn retry_unproven_change(
    target: &Path,
    previous: Option<&String>,
    id: &str,
    matched: usize,
    seeding: bool,
) -> bool {
    matched == 0
        && !seeding
        && previous.is_some_and(|old| old != id)
        && dir_key_withheld(target)
}

fn cache_files() -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for d in fs::read_dir(CACHE_DIR)? {
        let Ok(d) = d else { continue };
        let Ok(entries) = fs::read_dir(d.path()) else { continue };
        out.extend(entries.filter_map(|e| e.ok()).map(|e| e.path()));
    }
    Ok(out)
}

fn drop_entry(target: &Path, cache: &[PathBuf]) -> (usize, usize) {
    let keys = cache_keys(target);
    if keys.is_empty() {
        return (0, 0);
    }
    let (mut matched, mut removed) = (0usize, 0usize);
    for p in cache {
        let Some(name) = p.file_name().map(|n| n.to_string_lossy().into_owned()) else { continue };
        if !keys.iter().any(|k| name.starts_with(k.as_str())) {
            continue;
        }
        matched += 1;
        if fs::remove_file(p).is_ok() {
            removed += 1;
        }
    }
    (matched, removed)
}

fn read_state() -> Option<HashMap<PathBuf, String>> {
    let txt = match fs::read_to_string(STATE) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(_) => return None,
    };
    Some(
        txt.lines()
            .filter_map(|l| {
                let (t, id) = l.split_once('\t')?;
                Some((PathBuf::from(t), id.to_string()))
            })
            .collect(),
    )
}

fn identity(source: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(source).ok()?;
    Some(format!("{}\t{}", m.mtime(), m.size()))
}

/// `boot`: before Android starts. With no record yet, its parses there are of the stock APKs and
/// have to go; later they can already be of the served ones.
pub fn sync(served: &[(PathBuf, PathBuf)], boot: bool) -> Vec<PathBuf> {
    let (previous, seeding) = match read_state() {
        Some(p) => (p, !boot && !Path::new(STATE).exists()),
        None => {
            eprintln!(
                "nomount: pmcache: {STATE} exists but could not be read - adopting what is \
                 served now instead of treating every injected APK as changed"
            );
            (HashMap::new(), true)
        }
    };
    let cache = match cache_files() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            eprintln!(
                "nomount: pmcache: {CACHE_DIR} could not be read ({e}) - not recording what is \
                 served, so the next pass re-checks instead of adopting a parse it could not \
                 invalidate"
            );
            return Vec::new();
        }
    };

    let mut changed = Vec::new();
    let mut lines = Vec::new();

    for (target, source) in served.iter().filter(|(t, _)| is_rom_apk(t)) {
        let Some(id) = identity(source) else {
            // A transient stat failure is not a change. Dropping the row makes the next
            // pass see no previous identity, delete PM's cached parse and claim a reboot
            // is needed for an APK that never moved.
            if let Some(old) = previous.get(target) {
                lines.push(format!("{}\t{}", target.display(), old));
            }
            continue;
        };
        let stale = previous.get(target).map(String::as_str) != Some(id.as_str());
        let (matched, removed) =
            if !seeding && stale { drop_entry(target, &cache) } else { (0, 0) };
        if removed > 0 {
            changed.push(target.clone());
        }
        if matched > removed {
            eprintln!(
                "nomount: pmcache: {} cached parse(s) for {} would not delete - PM keeps \
                 serving its parse of the previous APK; retrying next pass",
                matched - removed,
                target.display()
            );
            if let Some(old) = previous.get(target) {
                lines.push(format!("{}\t{}", target.display(), old));
            }
            continue;
        }
        // Nothing matched at all, and the package key was never derivable because the
        // APK shares its directory. Recording the new identity here would mark the
        // change done, so the next pass sees nothing stale and never retries - and PM
        // keeps serving its parse of the previous APK forever, silently.
        if retry_unproven_change(target, previous.get(target), &id, matched, seeding) {
            eprintln!(
                "nomount: pmcache: no cached parse matched {} and it shares its directory, \
                 so the package key could not be derived - PM may still be serving the \
                 previous APK; retrying next pass",
                target.display()
            );
            if let Some(old) = previous.get(target) {
                lines.push(format!("{}\t{}", target.display(), old));
            }
            continue;
        }
        lines.push(format!("{}\t{}", target.display(), id));
    }

    let live: Vec<&PathBuf> = served.iter().map(|(t, _)| t).collect();
    for target in previous.keys().filter(|t| !live.contains(t)) {
        if seeding {
            continue;
        }
        let (matched, removed) = drop_entry(target, &cache);
        if removed > 0 {
            changed.push(target.clone());
        }
        if matched > removed {
            if let Some(old) = previous.get(target) {
                lines.push(format!("{}\t{}", target.display(), old));
            }
        }
    }

    if let Err(e) = crate::statefile::write_atomic(STATE, lines.join("\n")) {
        eprintln!("nomount: pmcache: could not write {STATE} ({e:#}) - the next pass will \
                   re-invalidate every served APK");
    }
    changed
}

pub fn add_pending(targets: &[PathBuf]) {
    if targets.is_empty() {
        return;
    }
    let Ok(mut all) = pending_result() else {
        eprintln!(
            "nomount: pmcache: {PENDING} could not be read - not rewriting it, so the {} APK(s) \
             recorded now are not added and the existing list is kept",
            targets.len()
        );
        return;
    };
    for t in targets {
        if !all.contains(t) {
            all.push(t.clone());
        }
    }
    let body: Vec<String> = all.iter().map(|t| t.display().to_string()).collect();
    if let Err(e) = crate::statefile::write_atomic(PENDING, body.join("\n")) {
        eprintln!(
            "nomount: pmcache: could not write {PENDING} ({e:#}) - {} APK(s) need a reboot and \
             nothing now records it",
            all.len()
        );
    }
}

fn pending_result() -> std::io::Result<Vec<PathBuf>> {
    match fs::read_to_string(PENDING) {
        Ok(t) => Ok(t.lines().filter(|l| !l.is_empty()).map(PathBuf::from).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// `Err` when the list exists but will not open, which is NOT the same as "nothing is
/// pending" - the caller that cannot tell them apart blames the kernel for a reboot it
/// simply could not see was due.
pub fn pending() -> std::io::Result<Vec<PathBuf>> {
    pending_result()
}

/// Files whose rule a reload changed. A process that mapped one before then shows it as
/// deleted until the reboot. Apart from PENDING, which the WebUI counts as system APKs.
const REMAPPED: &str = "/data/adb/nomount/map-reboot.list";

pub fn add_remapped(targets: &[PathBuf]) {
    if targets.is_empty() {
        return;
    }
    let mut all = remapped();
    all.extend(targets.iter().filter_map(|t| t.to_str()).map(str::to_owned));
    let mut rows: Vec<String> = all.into_iter().collect();
    rows.sort();
    if let Err(e) = crate::statefile::write_atomic(REMAPPED, rows.join("\n")) {
        eprintln!("nomount: could not write {REMAPPED}: {e:#}");
    }
}

pub fn remapped() -> HashSet<String> {
    fs::read_to_string(REMAPPED)
        .map(|s| s.lines().filter(|l| !l.is_empty()).map(str::to_owned).collect())
        .unwrap_or_default()
}

pub fn clear_pending() {
    let _ = fs::remove_file(PENDING);
    let _ = fs::remove_file(REMAPPED);
}

#[cfg(test)]
mod tests {

    #[test]
    fn parse_declared_takes_absolute_paths_and_drops_comments() {
        let set = parse_declared(
            "# a comment\n/system/lib64/libfoo.so\n  /product/lib64/libbar.so  # trailing\n\nrelative/no\n",
        );
        assert!(set.contains("/system/lib64/libfoo.so"));
        assert!(set.contains("/product/lib64/libbar.so"), "leading/trailing space is trimmed");
        assert!(!set.contains("relative/no"), "only absolute paths count");
        assert_eq!(set.len(), 2, "comments and blank lines contribute nothing");
    }

    #[test]
    fn zygote_mapped_dirs_are_public_for_replacements_only() {
        let none = HashSet::new();
        let z = |p: &str, stock: Option<bool>| public_given(Path::new(p), &none, || stock);
        assert!(z("/system/fonts/NotoColorEmoji.ttf", Some(true)));
        assert!(z("/product/fonts/Foo.ttf", Some(true)));
        assert!(z("/system/framework/framework-res.apk", Some(true)));
        assert!(z("/system/framework/arm64/boot.oat", Some(true)));
        assert!(!z("/system/fonts/ModuleOnly.ttf", Some(false)), "an added font stays hidden");
        assert!(!z("/system/framework/module.jar", Some(false)), "an added jar stays hidden");
        assert!(!z("/system/fonts/NotoColorEmoji.ttf", None), "unknown is hidden");
        assert!(!z("/system/etc/fonts.xml", Some(true)));
        assert!(!z("/data/fonts/files/x.ttf", Some(true)));
        assert!(!z("/system/lib64/libhwui.so", Some(true)));
        assert!(z("/system/app/A/A.apk", None));
        assert!(z("//system/fonts/NotoColorEmoji.ttf", Some(true)));
        assert!(z("/./system/fonts/NotoColorEmoji.ttf", Some(true)));
        assert!(!z("/system/../data/fonts/x.ttf", Some(true)));
        assert!(!z("system/fonts/NotoColorEmoji.ttf", Some(true)), "relative");
        let declared: HashSet<String> = ["/system/fonts/Added.ttf".to_string()].into();
        assert!(public_given(Path::new("/system/fonts/Added.ttf"), &declared, || Some(false)));
        let asked = std::cell::Cell::new(false);
        public_given(Path::new("/system/lib64/x.so"), &none, || {
            asked.set(true);
            None
        });
        assert!(!asked.get(), "stock is asked for zygote-dir targets only");
    }

    #[test]
    fn a_lib_is_not_structurally_public_but_can_be_declared() {
        // lib64 is not a PM scan dir, which is the whole reason the declared
        // half exists: nothing structural can reach a mapped library.
        assert!(!is_pm_published(Path::new("/system/lib64/libfoo.so")));
        assert!(is_pm_published(Path::new("/product/overlay/Foo.apk")));
        assert!(parse_declared("/system/lib64/libfoo.so\n").contains("/system/lib64/libfoo.so"));
    }
    use super::*;

    #[test]
    fn my_partition_apks_are_tracked() {
        assert!(is_rom_apk(Path::new("/my_product/app/Foo/Foo.apk")));
        assert!(is_rom_apk(Path::new("/my_stock/priv-app/Bar/Bar.apk")));
    }

    #[test]
    fn rom_partitions_cover_every_pm_scan_root() {
        for r in ROM_ROOTS {
            let name = r.trim_matches('/');
            assert!(
                ROM_PARTITIONS.contains(&name),
                "{name} is a pm scan root but not a known ROM partition"
            );
        }
        for extra in ["my_bigball", "my_manifest", "my_reserve"] {
            assert!(ROM_PARTITIONS.contains(&extra));
        }
    }

    #[test]
    fn only_rom_apks_are_pm_parsed() {
        assert!(is_rom_apk(Path::new("/product/priv-app/Contacts/Contacts.apk")));
        assert!(is_rom_apk(Path::new("/system/app/Foo/Foo.apk")));
        assert!(!is_rom_apk(Path::new("/data/app/~~x==/com.foo-1/base.apk")));
        assert!(!is_rom_apk(Path::new("/product/etc/config.xml")));
        assert!(!is_rom_apk(Path::new("/data/adb/nomount/apks/youtube-patched.apk")));
    }

    #[test]
    fn files_outside_a_pm_scan_dir_stay_hidden() {
        for p in [
            "/product/etc/foo.apk",
            "/product/media/x.apk",
            "/system/framework/bar.apk",
            "/vendor/lib/baz.apk",
            "/my_product/etc/extension/q.apk",
        ] {
            assert!(!is_pm_published(Path::new(p)), "{p} must not be public");
        }
        for p in [
            "/product/overlay/OxygenCustomizerComponentNB8.apk",
            "/product/priv-app/Mms/Mms.apk",
            "/product/priv-app/Mms/lib/arm64/libjni.so",
            "/system_ext/app/Foo/Foo.apk",
            "/system_ext/app/Foo/lib/arm64/libfoo.so",
            "/my_stock/priv-app/Bar/Bar.apk",
        ] {
            assert!(is_pm_published(Path::new(p)), "{p} should be public");
        }
        assert!(is_rom_apk(Path::new("/product/priv-app/Mms/Mms.apk")));
        assert!(!is_rom_apk(Path::new("/product/priv-app/Mms/lib/arm64/libjni.so")));
    }

    #[test]
    fn the_kernel_carries_the_same_pm_scan_lists() {
        let src = std::fs::read_to_string("hookless/src/nomount.c").expect(
            "hookless/src/nomount.c must be readable -- the engine lives in this repository \
             precisely so this invariant can be checked; if it has moved out again, this test \
             is the thing that has to move with it",
        );
        let fun = src
            .split_once("static bool nm_vpath_may_be_public")
            .map(|(_, r)| r)
            .expect("nm_vpath_may_be_public() not found - was it renamed?");
        let body = &fun[..fun.find("\n}").expect("unterminated function")];

        let table = |name: &str| -> Vec<String> {
            let at = body
                .find(&format!("*const {name}[] = {{"))
                .unwrap_or_else(|| panic!("the kernel's `{name}` table is gone or renamed"));
            let rest = &body[at..];
            let end = rest.find("};").expect("unterminated table");
            let mut out = Vec::new();
            let mut it = rest[..end].split('"');
            let _ = it.next();
            while let Some(word) = it.next() {
                out.push(word.to_string());
                if it.next().is_none() {
                    break;
                }
            }
            out.sort();
            out
        };

        let mut ours: Vec<String> = ROM_ROOTS
            .iter()
            .map(|r| r.trim_matches('/').to_string())
            .collect();
        ours.sort();
        assert_eq!(
            table("roots"),
            ours,
            "ROM_ROOTS and the kernel's roots[] have diverged -- a rule on a partition only \
             userspace knows about is granted --public here and stripped of it by the engine"
        );

        let mut dirs: Vec<String> =
            PM_SCAN_DIRS.iter().chain(ZYGOTE_DIRS).map(|d| d.to_string()).collect();
        dirs.sort();
        assert_eq!(
            table("dirs"),
            dirs,
            "PM_SCAN_DIRS + ZYGOTE_DIRS and the kernel's dirs[] have diverged - same failure, one \
             level down"
        );
    }

    #[test]
    fn cache_keys_cover_file_and_dedicated_dir() {
        let dir = std::env::temp_dir().join("nm-pmcache-test/priv-app/Contacts");
        fs::create_dir_all(&dir).unwrap();
        let apk = dir.join("Contacts.apk");
        fs::write(&apk, b"x").unwrap();
        let keys = cache_keys(&apk);
        assert!(keys.contains(&"Contacts.apk-".to_string()));
        assert!(keys.contains(&"Contacts-".to_string()), "own dir contributes its name");
        assert!(!"ContactsProvider-16-1".starts_with("Contacts-"));

        let shared = std::env::temp_dir().join("nm-pmcache-test/overlay");
        fs::create_dir_all(&shared).unwrap();
        fs::write(shared.join("A.apk"), b"x").unwrap();
        fs::write(shared.join("B.apk"), b"x").unwrap();
        assert_eq!(cache_keys(&shared.join("A.apk")), vec!["A.apk-".to_string()]);
        let _ = fs::remove_dir_all(std::env::temp_dir().join("nm-pmcache-test"));
    }

    #[test]
    fn a_new_apk_in_a_shared_directory_is_recorded_not_retried() {
        let d = tempfile::tempdir().unwrap();
        let shared = d.path().join("overlay");
        fs::create_dir_all(&shared).unwrap();
        fs::write(shared.join("Old.apk"), b"x").unwrap();
        fs::write(shared.join("New.apk"), b"x").unwrap();
        let apk = shared.join("New.apk");
        let now = "200\t7".to_string();
        let before = "100\t7".to_string();

        assert!(
            !retry_unproven_change(&apk, None, &now, 0, false),
            "no previous identity: PM never parsed an earlier APK here, so recording it is right; \
             withholding it made the late reload delete PM's fresh parse and ask for a reboot"
        );
        assert!(
            retry_unproven_change(&apk, Some(&before), &now, 0, false),
            "a real change whose package key could not be derived is still retried"
        );
        assert!(!retry_unproven_change(&apk, Some(&now), &now, 0, false), "unchanged");
        assert!(!retry_unproven_change(&apk, Some(&before), &now, 1, false), "a parse was dropped");
        assert!(!retry_unproven_change(&apk, Some(&before), &now, 0, true), "seeding adopts");

        let own = d.path().join("app/Foo");
        fs::create_dir_all(&own).unwrap();
        fs::write(own.join("Foo.apk"), b"x").unwrap();
        assert!(
            !retry_unproven_change(&own.join("Foo.apk"), Some(&before), &now, 0, false),
            "a dedicated directory's key is derivable, so zero matches means nothing was cached"
        );
    }

    #[test]
    fn reload_sees_a_public_txt_edit_and_not_the_flag_the_engine_dropped() {
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<HashSet<String>>();
        let (hosts, lib) = (Path::new("/system/etc/hosts"), Path::new("/system/lib64/libx.so"));
        let applied = set(&["/system/etc/hosts"]);
        let now = set(&["/system/etc/hosts", "/system/lib64/libx.so"]);
        assert!(!declaration_changed(Some(&applied), &now, hosts), "declared both times");
        assert!(declaration_changed(Some(&applied), &now, lib), "added since");
        assert!(declaration_changed(Some(&now), &applied, lib), "taken off since");
        assert!(!declaration_changed(None, &now, lib), "no record yet adopts what is live");
    }

    #[test]
    fn a_target_the_pass_did_not_reapply_keeps_its_old_declaration() {
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<HashSet<String>>();
        let applied = set(&["/a"]);
        let now = set(&["/b"]);
        let held = [PathBuf::from("/a"), PathBuf::from("/b")];
        assert_eq!(parse_declared(&applied_body(Some(&applied), &now, &held)), applied);
        assert_eq!(parse_declared(&applied_body(Some(&applied), &now, &[])), now);
    }
}
